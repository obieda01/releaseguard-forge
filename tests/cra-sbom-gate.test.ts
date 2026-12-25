import { describe, expect, it } from 'vitest';
import {
  buildCraAnnexViiJson,
  buildCraEvidenceMarkdown,
  evaluateCraReleaseGate,
  SAMPLE_CRA_SECURITY_MD,
  SAMPLE_CYCLONEDX_SBOM,
} from '../src/core/cra-sbom-gate';

describe('Wave-6 Engine #4: EU CRA SBOM/VEX CI Release Gate', () => {
  it('passes valid CycloneDX 1.5 SBOM + Art. 14 SECURITY.md', () => {
    const rep = evaluateCraReleaseGate({
      productName: 'eu-edge-service',
      version: '2.4.0',
      sbomJson: SAMPLE_CYCLONEDX_SBOM,
      securityMd: SAMPLE_CRA_SECURITY_MD,
    });
    expect(rep.verdict).toBe('CRA_READY');
    expect(rep.score).toBe(100);
    expect(rep.sbomFormat).toBe('cyclonedx');
    expect(rep.attestationSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(buildCraEvidenceMarkdown(rep)).toContain('CRA_READY');
    expect(buildCraAnnexViiJson(rep)).toContain('Regulation (EU) 2024/2847');
  });

  it('blocks release on unmitigated CRITICAL CVE or missing Art. 14 SECURITY.md', () => {
    const rep = evaluateCraReleaseGate({
      productName: 'eu-edge-service',
      version: '2.4.1',
      sbomJson: SAMPLE_CYCLONEDX_SBOM,
      securityMd: 'Contact us.',
      vexVulnerabilities: [
        { id: 'CVE-2026-99999', severity: 'critical', component: 'openssl@3.0', vexStatus: 'affected' },
      ],
    });
    expect(rep.verdict).toBe('CRA_BLOCKED_NONCOMPLIANT');
    expect(rep.unmitigatedHighOrCritical.length).toBe(1);
    expect(rep.score).toBeLessThan(60);
  });

  it('accepts SPDX 2.3 JSON and VEX not_affected justification', () => {
    const spdx = JSON.stringify({
      spdxVersion: 'SPDX-2.3',
      creationInfo: { creators: ['Organization: Acme EU'] },
      packages: [
        {
          name: 'lodash',
          versionInfo: '4.17.21',
          externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.21' }],
        },
      ],
    });
    const rep = evaluateCraReleaseGate({
      productName: 'spdx-app',
      version: '1.0.0',
      sbomJson: spdx,
      securityMd: SAMPLE_CRA_SECURITY_MD,
      vexVulnerabilities: [
        {
          id: 'CVE-2026-1234',
          severity: 'high',
          component: 'lodash',
          vexStatus: 'not_affected',
          vexJustification: 'vulnerable_code_not_in_execute_path',
        },
      ],
    });
    expect(rep.verdict).toBe('CRA_READY');
    expect(rep.sbomFormat).toBe('spdx');
  });
});
