import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { describe, expect, it } from 'vitest';
import {
  buildAuditEvidenceCsv,
  buildAuditEvidenceMarkdown,
  DEMO_RELEASE_ISSUES,
  evaluateReleaseReadiness,
  type JiraIssueAuditInput,
} from '../src/core/audit-engine';

const ROOT = path.resolve(process.cwd());

describe('ReleaseGuard SOC2 / ISO-27001 Forge Audit Engine', () => {
  it('scores a clean 5-issue release at 100/100 READY_TO_SHIP (7/7 gates)', () => {
    const report = evaluateReleaseReadiness({
      projectKey: 'CORE',
      versionName: 'v2.4.0',
      issues: DEMO_RELEASE_ISSUES,
      evaluatedAtIso: '2026-12-23T12:00:00.000Z',
    });
    expect(report.releaseScore).toBe(100);
    expect(report.verdict).toBe('READY_TO_SHIP');
    expect(report.gates.length).toBe(7);
    expect(report.gates.every((g) => g.passed)).toBe(true);
    expect(report.attestationSha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it('blocks release when an open Blocker/Highest issue exists', () => {
    const issues: JiraIssueAuditInput[] = [
      ...DEMO_RELEASE_ISSUES,
      {
        key: 'CORE-201',
        summary: 'Checkout timeout under load',
        statusName: 'In Progress',
        statusCategory: 'indeterminate',
        priorityName: 'Highest',
        issueType: 'Bug',
        assigneeAccountId: 'acc-1',
        assigneeDisplayName: 'Alex',
        reporterAccountId: 'acc-2',
        labels: [],
        descriptionText: 'Investigating Redis connection pool exhaustion across nodes.',
      },
    ];
    const report = evaluateReleaseReadiness({
      projectKey: 'CORE',
      versionName: 'v2.4.1',
      issues,
    });
    expect(report.verdict).toBe('BLOCKED_NONCOMPLIANT');
    const gate = report.gates.find((g) => g.id === 'noOpenBlockers');
    expect(gate?.passed).toBe(false);
    expect(gate?.failedIssueKeys).toContain('CORE-201');
  });

  it('blocks release on unresolved security/CVE bugs', () => {
    const issues: JiraIssueAuditInput[] = [
      ...DEMO_RELEASE_ISSUES,
      {
        key: 'SEC-99',
        summary: 'Upgrade vulnerable XML parser',
        statusName: 'To Do',
        statusCategory: 'new',
        priorityName: 'Medium',
        issueType: 'Bug',
        assigneeAccountId: 'acc-1',
        assigneeDisplayName: 'Alex',
        reporterAccountId: 'acc-2',
        labels: ['CVE', 'security'],
        descriptionText: 'Patching CVE-2026-9999 in backend parser dependency.',
      },
    ];
    const report = evaluateReleaseReadiness({
      projectKey: 'SEC',
      versionName: 'v1.0.0',
      issues,
    });
    expect(report.verdict).toBe('BLOCKED_NONCOMPLIANT');
    expect(report.gates.find((g) => g.id === 'noUnresolvedSecurityBugs')?.failedIssueKeys).toEqual(['SEC-99']);
  });

  it('flags unassigned, empty evidence, separation of duties, and missing rollback plan', () => {
    const issues: JiraIssueAuditInput[] = [
      {
        key: 'BAD-1',
        summary: 'Schema migration without notes',
        statusName: 'Done',
        statusCategory: 'done',
        priorityName: 'Medium',
        issueType: 'Task',
        assigneeAccountId: null,
        assigneeDisplayName: null,
        reporterAccountId: 'acc-1',
        labels: ['db-schema'],
        descriptionText: 'short',
      },
      {
        key: 'BAD-2',
        summary: 'Self-approved change',
        statusName: 'Done',
        statusCategory: 'done',
        priorityName: 'Low',
        issueType: 'Task',
        assigneeAccountId: 'acc-9',
        assigneeDisplayName: 'Sam',
        reporterAccountId: 'acc-9',
        labels: [],
        descriptionText: 'Updated billing retry logic for webhook handler timeouts.',
        hasLinkedPrOrEvidence: false,
      },
    ];
    const report = evaluateReleaseReadiness({
      projectKey: 'BAD',
      versionName: 'v0.1.0',
      issues,
    });
    expect(report.verdict).toBe('BLOCKED_NONCOMPLIANT');
    expect(report.gates.find((g) => g.id === 'allAssigned')?.failedIssueKeys).toEqual(['BAD-1']);
    expect(report.gates.find((g) => g.id === 'hasDescriptionOrEvidence')?.failedIssueKeys).toEqual(['BAD-1']);
    expect(report.gates.find((g) => g.id === 'rollbackPlanOnHighRisk')?.failedIssueKeys).toEqual(['BAD-1']);
    expect(report.gates.find((g) => g.id === 'separationOfDuties')?.failedIssueKeys).toEqual(['BAD-2']);
  });

  it('produces deterministic SHA-256 attestation hashes', () => {
    const r1 = evaluateReleaseReadiness({
      projectKey: 'CORE',
      versionName: 'v2.4.0',
      issues: DEMO_RELEASE_ISSUES,
    });
    const r2 = evaluateReleaseReadiness({
      projectKey: 'CORE',
      versionName: 'v2.4.0',
      issues: [...DEMO_RELEASE_ISSUES].reverse(),
    });
    expect(r1.attestationSha256).toBe(r2.attestationSha256);

    const modified = DEMO_RELEASE_ISSUES.map((i, idx) =>
      idx === 0 ? { ...i, statusCategory: 'indeterminate' as const } : i
    );
    const r3 = evaluateReleaseReadiness({
      projectKey: 'CORE',
      versionName: 'v2.4.0',
      issues: modified,
    });
    expect(r3.attestationSha256).not.toBe(r1.attestationSha256);
  });

  it('neutralizes Excel formula injection in CSV export and renders Markdown report', () => {
    const report = evaluateReleaseReadiness({
      projectKey: '=SUM(A1:A5)',
      versionName: 'v2.4.0',
      issues: DEMO_RELEASE_ISSUES,
    });
    const csv = buildAuditEvidenceCsv(report);
    expect(csv).toContain("'=SUM(A1:A5)");
    const md = buildAuditEvidenceMarkdown(report);
    expect(md).toContain('# ReleaseGuard SOC2 / ISO-27001 Release Sign-Off');
    expect(md).toContain(report.attestationSha256);
  });

  it('satisfies Runs-on-Atlassian zero-egress manifest.yml invariants', () => {
    const raw = fs.readFileSync(path.join(ROOT, 'manifest.yml'), 'utf8');
    const doc = yaml.load(raw) as {
      app: { runtime: { name: string } };
      permissions: { scopes: string[]; external?: unknown };
      resources: Array<{ key: string; path: string }>;
      modules: { function: Array<{ key: string; handler: string }> };
    };
    expect(doc.app.runtime.name).toBe('nodejs22.x');
    expect(doc.permissions.external).toBeUndefined();
    expect(doc.permissions.scopes.sort()).toEqual(['read:jira-user', 'read:jira-work', 'storage:app'].sort());

    for (const res of doc.resources) {
      expect(fs.existsSync(path.join(ROOT, res.path)), `Missing resource ${res.path}`).toBe(true);
    }
    for (const fn of doc.modules.function) {
      const rel = fn.handler.split('.')[0];
      expect(
        fs.existsSync(path.join(ROOT, 'src', `${rel}.ts`)),
        `Missing handler file src/${rel}.ts`
      ).toBe(true);
    }
  });
});
