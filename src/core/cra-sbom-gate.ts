import crypto from 'node:crypto';

export type CraVerdict = 'CRA_READY' | 'CRA_HOLD_WARNING' | 'CRA_BLOCKED_NONCOMPLIANT';

export interface CraVulnerabilityInput {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  component: string;
  vexStatus?: 'not_affected' | 'fixed' | 'affected' | 'under_investigation';
  vexJustification?: string;
}

export interface CraGateInput {
  productName: string;
  version: string;
  sbomJson?: string;
  securityMd?: string;
  vexVulnerabilities?: CraVulnerabilityInput[];
  evaluatedAtIso?: string;
}

export interface CraGateCheck {
  id: string;
  title: string;
  articleRef: string;
  severity: 'blocker' | 'warning';
  passed: boolean;
  detail: string;
}

export interface CraReleaseGateReport {
  productName: string;
  version: string;
  evaluatedAtIso: string;
  sbomFormat: 'cyclonedx' | 'spdx' | 'unknown';
  sbomSpecVersion: string | null;
  componentCount: number;
  componentsWithPurl: number;
  score: number;
  verdict: CraVerdict;
  checks: CraGateCheck[];
  unmitigatedHighOrCritical: string[];
  attestationSha256: string;
  maxFineExposureRef: string;
}

export function evaluateCraReleaseGate(input: CraGateInput): CraReleaseGateReport {
  let sbomFormat: 'cyclonedx' | 'spdx' | 'unknown' = 'unknown';
  let sbomSpecVersion: string | null = null;
  let componentCount = 0;
  let componentsWithPurl = 0;
  let componentsWithVersion = 0;
  let hasSupplierOrAuthor = false;
  let sbomValidJson = false;

  const vulns: CraVulnerabilityInput[] = [...(input.vexVulnerabilities || [])];

  if (input.sbomJson && input.sbomJson.trim()) {
    try {
      const parsed = JSON.parse(input.sbomJson.replace(/^\uFEFF/, '')) as Record<string, unknown>;
      sbomValidJson = true;

      if (String(parsed.bomFormat || '').toLowerCase() === 'cyclonedx') {
        sbomFormat = 'cyclonedx';
        sbomSpecVersion = typeof parsed.specVersion === 'string' ? parsed.specVersion : null;
        const comps = Array.isArray(parsed.components) ? parsed.components : [];
        componentCount = comps.length;
        for (const c of comps) {
          const rec = c as Record<string, unknown>;
          if (typeof rec.purl === 'string' && rec.purl.startsWith('pkg:')) componentsWithPurl += 1;
          if (typeof rec.version === 'string' && rec.version.trim()) componentsWithVersion += 1;
        }
        const meta = parsed.metadata as Record<string, unknown> | undefined;
        hasSupplierOrAuthor = Boolean(meta?.supplier || meta?.authors || meta?.component);
        if (Array.isArray(parsed.vulnerabilities) && vulns.length === 0) {
          for (const v of parsed.vulnerabilities) {
            const vr = v as Record<string, unknown>;
            const ratings = Array.isArray(vr.ratings) ? vr.ratings : [];
            const sev = String((ratings[0] as Record<string, unknown> | undefined)?.severity || 'low').toLowerCase();
            const analysis = (vr.analysis || {}) as Record<string, unknown>;
            vulns.push({
              id: String(vr.id || 'UNKNOWN-CVE'),
              severity: sev === 'critical' || sev === 'high' || sev === 'medium' ? sev : 'low',
              component: String(vr.source || 'sbom-component'),
              vexStatus:
                analysis.state === 'not_affected' || analysis.state === 'resolved'
                  ? analysis.state === 'resolved'
                    ? 'fixed'
                    : 'not_affected'
                  : 'affected',
              vexJustification: typeof analysis.detail === 'string' ? analysis.detail : undefined,
            });
          }
        }
      } else if (typeof parsed.spdxVersion === 'string') {
        sbomFormat = 'spdx';
        sbomSpecVersion = parsed.spdxVersion;
        const pkgs = Array.isArray(parsed.packages) ? parsed.packages : [];
        componentCount = pkgs.length;
        for (const p of pkgs) {
          const rec = p as Record<string, unknown>;
          const refs = Array.isArray(rec.externalRefs) ? rec.externalRefs : [];
          if (refs.some((r) => (r as Record<string, unknown>)?.referenceType === 'purl')) {
            componentsWithPurl += 1;
          }
          if (typeof rec.versionInfo === 'string' && rec.versionInfo.trim()) componentsWithVersion += 1;
        }
        const info = parsed.creationInfo as Record<string, unknown> | undefined;
        hasSupplierOrAuthor = Boolean(info && Array.isArray(info.creators) && info.creators.length > 0);
      }
    } catch {
      sbomValidJson = false;
    }
  }

  const supportedSpec =
    (sbomFormat === 'cyclonedx' && /^(1\.[456])/.test(sbomSpecVersion || '')) ||
    (sbomFormat === 'spdx' && /^SPDX-2\.[23]/.test(sbomSpecVersion || ''));

  const secMd = (input.securityMd || '').trim();
  const hasSecurityContact = /(mailto:|security@|https:\/\/|@)/i.test(secMd);
  const hasArt14Sla = /(24\s*h|72\s*h|enisa|csirt|early\s*warning|article\s*14)/i.test(secMd);

  const unmitigatedHighOrCritical = vulns
    .filter((v) => v.severity === 'critical' || v.severity === 'high')
    .filter((v) => !(v.vexStatus === 'fixed' || v.vexStatus === 'not_affected'))
    .map((v) => `${v.id} (${v.severity.toUpperCase()} · ${v.component})`);

  const checks: CraGateCheck[] = [
    {
      id: 'sbom_machine_readable',
      title: 'Machine-Readable SBOM (CycloneDX 1.4–1.6 or SPDX 2.2–2.3)',
      articleRef: 'CRA Annex I Part II (1)',
      severity: 'blocker',
      passed: sbomValidJson && supportedSpec && componentCount > 0,
      detail:
        sbomValidJson && supportedSpec
          ? `${sbomFormat.toUpperCase()} ${sbomSpecVersion} · ${componentCount} component(s)`
          : 'Provide valid CycloneDX 1.4–1.6 or SPDX 2.2–2.3 JSON with >=1 component.',
    },
    {
      id: 'sbom_purl_completeness',
      title: 'Component PURL & Version Completeness (>=80%)',
      articleRef: 'CRA Annex I Part II (1) / BSI TR-03183-2',
      severity: 'warning',
      passed:
        componentCount > 0 &&
        componentsWithPurl / componentCount >= 0.8 &&
        componentsWithVersion / componentCount >= 0.8,
      detail:
        componentCount > 0
          ? `PURL ${componentsWithPurl}/${componentCount} · Versions ${componentsWithVersion}/${componentCount}`
          : 'No components parsed.',
    },
    {
      id: 'sbom_supplier_metadata',
      title: 'Manufacturer / Supplier Attribution Metadata Present',
      articleRef: 'CRA Annex VII (Technical Documentation)',
      severity: 'warning',
      passed: hasSupplierOrAuthor,
      detail: hasSupplierOrAuthor
        ? 'Supplier/creator metadata detected.'
        : 'Add metadata.supplier / creationInfo.creators to SBOM.',
    },
    {
      id: 'art14_security_md',
      title: 'SECURITY.md Disclosure Contact & Art. 14 SLA (Live Sep 11, 2026)',
      articleRef: 'CRA Art. 14 (24h Early Warning / 72h Notice)',
      severity: 'blocker',
      passed: secMd.length >= 40 && hasSecurityContact && hasArt14Sla,
      detail:
        secMd.length >= 40 && hasSecurityContact && hasArt14Sla
          ? 'SECURITY.md includes contact + 24h/72h ENISA Art. 14 SLA.'
          : 'Add security contact email/URL and explicit 24h/72h ENISA/CSIRT Art. 14 SLA in SECURITY.md.',
    },
    {
      id: 'vex_no_unmitigated_critical',
      title: 'Zero Unmitigated CRITICAL/HIGH Vulnerabilities (VEX)',
      articleRef: 'CRA Annex I Part I (2)(a)',
      severity: 'blocker',
      passed: unmitigatedHighOrCritical.length === 0,
      detail:
        unmitigatedHighOrCritical.length === 0
          ? 'All CRITICAL/HIGH vulnerabilities patched or justified via VEX.'
          : `Unmitigated: ${unmitigatedHighOrCritical.join(', ')}`,
    },
  ];

  const weights: Record<string, number> = {
    sbom_machine_readable: 30,
    art14_security_md: 25,
    vex_no_unmitigated_critical: 25,
    sbom_purl_completeness: 10,
    sbom_supplier_metadata: 10,
  };

  let score = 0;
  let hasBlocker = false;
  let hasWarning = false;
  for (const c of checks) {
    if (c.passed) score += weights[c.id] || 0;
    else if (c.severity === 'blocker') hasBlocker = true;
    else hasWarning = true;
  }

  const verdict: CraVerdict = hasBlocker
    ? 'CRA_BLOCKED_NONCOMPLIANT'
    : hasWarning
      ? 'CRA_HOLD_WARNING'
      : 'CRA_READY';

  const canonical = JSON.stringify({
    productName: input.productName,
    version: input.version,
    sbomFormat,
    sbomSpecVersion,
    componentCount,
    score,
    verdict,
    checks: checks.map((c) => ({ id: c.id, passed: c.passed })),
  });
  const attestationSha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');

  return {
    productName: input.productName,
    version: input.version,
    evaluatedAtIso: input.evaluatedAtIso || new Date().toISOString(),
    sbomFormat,
    sbomSpecVersion,
    componentCount,
    componentsWithPurl,
    score,
    verdict,
    checks,
    unmitigatedHighOrCritical,
    attestationSha256,
    maxFineExposureRef: 'Up to €15M or 2.5% worldwide annual turnover (CRA Art. 64)',
  };
}

export function buildCraEvidenceMarkdown(report: CraReleaseGateReport): string {
  const lines = [
    `# EU Cyber Resilience Act (CRA) Release Gate Report`,
    ``,
    `- **Product / Version:** \`${report.productName}\` / \`${report.version}\``,
    `- **Verdict:** **${report.verdict}** (${report.score}/100)`,
    `- **SBOM:** ${report.sbomFormat.toUpperCase()} ${report.sbomSpecVersion || 'N/A'} (${report.componentCount} components)`,
    `- **Penalty Reference:** ${report.maxFineExposureRef}`,
    `- **Attestation SHA-256:** \`${report.attestationSha256}\``,
    ``,
    `| Check | Regulation Ref | Severity | Status | Detail |`,
    `| --- | --- | --- | --- | --- |`,
  ];
  for (const c of report.checks) {
    lines.push(`| ${c.title} | ${c.articleRef} | ${c.severity.toUpperCase()} | ${c.passed ? 'PASS' : 'FAIL'} | ${c.detail} |`);
  }
  return lines.join('\n') + '\n';
}

export function buildCraAnnexViiJson(report: CraReleaseGateReport): string {
  return JSON.stringify(
    {
      schema: 'eu-cra-annex-vii-pre-attestation/v1',
      regulation: 'Regulation (EU) 2024/2847 (Art. 14 live 2026-09-11; full compliance 2027-12-11)',
      ...report,
    },
    null,
    2
  );
}

export const SAMPLE_CYCLONEDX_SBOM = JSON.stringify(
  {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      supplier: { name: 'Example EU Software GmbH' },
      component: { type: 'application', name: 'eu-edge-service', version: '2.4.0' },
    },
    components: [
      { type: 'library', name: 'react', version: '19.0.0', purl: 'pkg:npm/react@19.0.0' },
      { type: 'library', name: 'zod', version: '3.24.2', purl: 'pkg:npm/zod@3.24.2' },
    ],
    vulnerabilities: [],
  },
  null,
  2
);

export const SAMPLE_CRA_SECURITY_MD = `# Security Policy (EU CRA Article 14 Compliant)

Report vulnerabilities to security@example.eu.
Actively exploited vulnerabilities follow ENISA/CSIRT Article 14 timelines: 24h early warning and 72h notification.`;
