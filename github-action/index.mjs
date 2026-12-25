import crypto from 'node:crypto';
import fs from 'node:fs';

function getInput(name, fallback = '') {
  const key = `INPUT_${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
  return (process.env[key] ?? fallback).trim();
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    fs.appendFileSync(outFile, `${name}=${value}\n`, 'utf8');
  }
}

const sbomPath = getInput('sbom-path');
const secPath = getInput('security-md-path', 'SECURITY.md');
const productName = getInput('product-name', process.env.GITHUB_REPOSITORY || 'local-product');
const version = getInput('version', process.env.GITHUB_REF_NAME || '1.0.0');
const failOnBlocker = getInput('fail-on-blocker', 'true').toLowerCase() !== 'false';
const licenseKey = getInput('license-key', '');

const sbomJson = sbomPath && fs.existsSync(sbomPath) ? fs.readFileSync(sbomPath, 'utf8') : '';
const securityMd = secPath && fs.existsSync(secPath) ? fs.readFileSync(secPath, 'utf8') : '';

let format = 'unknown';
let spec = null;
let count = 0;
let purls = 0;
let versions = 0;
let hasSupplier = false;
let unmitigated = [];

if (sbomJson) {
  try {
    const data = JSON.parse(sbomJson.replace(/^\uFEFF/, ''));
    if (String(data.bomFormat || '').toLowerCase() === 'cyclonedx') {
      format = 'cyclonedx';
      spec = String(data.specVersion || '');
      const comps = Array.isArray(data.components) ? data.components : [];
      count = comps.length;
      for (const c of comps) {
        if (typeof c.purl === 'string' && c.purl.startsWith('pkg:')) purls += 1;
        if (typeof c.version === 'string' && c.version.trim()) versions += 1;
      }
      hasSupplier = Boolean(data.metadata && (data.metadata.supplier || data.metadata.authors || data.metadata.component));
      for (const v of Array.isArray(data.vulnerabilities) ? data.vulnerabilities : []) {
        const sev = String(v?.ratings?.[0]?.severity || 'low').toLowerCase();
        const st = String(v?.analysis?.state || '');
        if ((sev === 'critical' || sev === 'high') && st !== 'not_affected' && st !== 'resolved') {
          unmitigated.push(`${v.id || 'CVE'} (${sev.toUpperCase()})`);
        }
      }
    } else if (typeof data.spdxVersion === 'string') {
      format = 'spdx';
      spec = data.spdxVersion;
      const pkgs = Array.isArray(data.packages) ? data.packages : [];
      count = pkgs.length;
      for (const p of pkgs) {
        const refs = Array.isArray(p.externalRefs) ? p.externalRefs : [];
        if (refs.some((r) => r?.referenceType === 'purl')) purls += 1;
        if (typeof p.versionInfo === 'string' && p.versionInfo.trim()) versions += 1;
      }
      hasSupplier = Boolean(data.creationInfo && Array.isArray(data.creationInfo.creators) && data.creationInfo.creators.length > 0);
    }
  } catch {
    format = 'invalid_json';
  }
}

const specOk =
  (format === 'cyclonedx' && /^(1\.[456])/.test(spec || '')) ||
  (format === 'spdx' && /^SPDX-2\.[23]/.test(spec || ''));
const secOk =
  securityMd.length >= 40 &&
  /(mailto:|security@|https:\/\/|@)/i.test(securityMd) &&
  /(24\s*h|72\s*h|enisa|csirt|early\s*warning|article\s*14)/i.test(securityMd);
const purlOk = count > 0 && purls / count >= 0.8 && versions / count >= 0.8;

const checks = [
  { id: 'sbom_machine_readable', ok: specOk && count > 0, blocker: true, w: 30, label: `SBOM (${format} ${spec || 'N/A'}, ${count} comps)` },
  { id: 'art14_security_md', ok: secOk, blocker: true, w: 25, label: 'SECURITY.md Art. 14 SLA (24h/72h ENISA)' },
  { id: 'vex_no_unmitigated', ok: unmitigated.length === 0, blocker: true, w: 25, label: unmitigated.length ? `Unmitigated: ${unmitigated.join(', ')}` : 'Zero unmitigated CRIT/HIGH CVEs' },
  { id: 'sbom_purl_completeness', ok: purlOk, blocker: false, w: 10, label: `PURL ${purls}/${count} · Versions ${versions}/${count}` },
  { id: 'sbom_supplier', ok: hasSupplier, blocker: false, w: 10, label: 'Supplier/Creator metadata' },
];

const score = checks.reduce((a, c) => a + (c.ok ? c.w : 0), 0);
const hasBlocker = checks.some((c) => c.blocker && !c.ok);
const hasWarn = checks.some((c) => !c.blocker && !c.ok);
const verdict = hasBlocker ? 'CRA_BLOCKED_NONCOMPLIANT' : hasWarn ? 'CRA_HOLD_WARNING' : 'CRA_READY';

const sha = crypto
  .createHash('sha256')
  .update(JSON.stringify({ productName, version, format, spec, count, score, verdict }), 'utf8')
  .digest('hex');

setOutput('verdict', verdict);
setOutput('score', String(score));
setOutput('attestation-sha256', sha);

const summary = [
  `## ReleaseGuard EU CRA Gate: **${verdict}** (${score}/100)`,
  `- Product: \`${productName}\` \`${version}\``,
  `- License Tier: ${licenseKey.startsWith('RG-CRA-') ? 'PRO/ORG (Annex VII Export Enabled)' : 'FREE (Pre-Audit — upgrade at https://schengenaudit.app/en/cra-gate)'}`,
  `- Attestation SHA-256: \`${sha}\``,
  '',
  ...checks.map((c) => `- ${c.ok ? 'PASS' : c.blocker ? 'BLOCKER FAIL' : 'WARN'}: ${c.label}`),
].join('\n');

console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`, 'utf8');
}

if (failOnBlocker && verdict === 'CRA_BLOCKED_NONCOMPLIANT') {
  process.exitCode = 1;
}
