import crypto from 'node:crypto';

export type IssueStatusCategory = 'new' | 'indeterminate' | 'done';

export interface JiraIssueAuditInput {
  key: string;
  summary: string;
  statusName: string;
  statusCategory: IssueStatusCategory;
  priorityName: string;
  issueType: string;
  assigneeAccountId: string | null;
  assigneeDisplayName: string | null;
  reporterAccountId: string | null;
  labels: string[];
  descriptionText: string;
  hasLinkedPrOrEvidence?: boolean;
  updatedAt?: string;
}

export interface ReleaseGuardPolicy {
  noOpenBlockers: boolean;
  allIssuesDone: boolean;
  allAssigned: boolean;
  hasDescriptionOrEvidence: boolean;
  noUnresolvedSecurityBugs: boolean;
  separationOfDuties: boolean;
  rollbackPlanOnHighRisk: boolean;
}

export const DEFAULT_POLICY: ReleaseGuardPolicy = {
  noOpenBlockers: true,
  allIssuesDone: true,
  allAssigned: true,
  hasDescriptionOrEvidence: true,
  noUnresolvedSecurityBugs: true,
  separationOfDuties: true,
  rollbackPlanOnHighRisk: true,
};

export interface GateResult {
  id: keyof ReleaseGuardPolicy;
  title: string;
  controlRef: string;
  severity: 'blocker' | 'warning';
  passed: boolean;
  failedIssueKeys: string[];
  recommendation: string;
}

export type ReleaseVerdict = 'READY_TO_SHIP' | 'HOLD_WARNING' | 'BLOCKED_NONCOMPLIANT';

export interface ReleaseReadinessReport {
  projectKey: string;
  versionName: string;
  evaluatedAtIso: string;
  totalIssues: number;
  doneIssues: number;
  releaseScore: number;
  verdict: ReleaseVerdict;
  gates: GateResult[];
  attestationSha256: string;
  policyApplied: ReleaseGuardPolicy;
}

export interface SingleIssueReadiness {
  key: string;
  score: number;
  passed: boolean;
  blockers: string[];
  warnings: string[];
}

const BLOCKER_PRIORITIES = new Set(['highest', 'blocker', 'critical']);
const SECURITY_LABELS = new Set(['security', 'cve', 'vulnerability', 'sev1']);
const REVIEWED_LABELS = new Set(['qa-approved', 'peer-reviewed', 'reviewed']);
const EVIDENCE_LABELS = new Set(['qa-verified', 'evidence-attached']);
const HIGH_RISK_LABELS = new Set(['breaking-change', 'migration', 'db-schema', 'infra']);
const EVIDENCE_LINK_RE = /(?:github\.com|gitlab\.com|bitbucket\.org|\/pull\/|\/commit\/)/i;
const ROLLBACK_RE = /\b(?:rollback|revert|backout)\b/i;

function normalizeLabels(labels: string[]): Set<string> {
  return new Set((labels || []).map((l) => String(l).trim().toLowerCase()));
}

function hasIssueEvidence(issue: JiraIssueAuditInput, labels: Set<string>): boolean {
  if (issue.hasLinkedPrOrEvidence) return true;
  const desc = String(issue.descriptionText || '').trim();
  if (desc.length >= 20) return true;
  if (EVIDENCE_LINK_RE.test(desc)) return true;
  for (const lab of EVIDENCE_LABELS) {
    if (labels.has(lab)) return true;
  }
  return false;
}

function isBlockerIssueOpen(issue: JiraIssueAuditInput): boolean {
  return (
    issue.statusCategory !== 'done' &&
    BLOCKER_PRIORITIES.has(String(issue.priorityName || '').trim().toLowerCase())
  );
}

function isSecurityBugOpen(issue: JiraIssueAuditInput, labels: Set<string>): boolean {
  if (issue.statusCategory === 'done') return false;
  for (const lab of SECURITY_LABELS) {
    if (labels.has(lab)) return true;
  }
  return false;
}

function failsSeparationOfDuties(issue: JiraIssueAuditInput, labels: Set<string>): boolean {
  if (!issue.assigneeAccountId || !issue.reporterAccountId) return false;
  if (issue.assigneeAccountId !== issue.reporterAccountId) return false;
  if (issue.hasLinkedPrOrEvidence) return false;
  for (const lab of REVIEWED_LABELS) {
    if (labels.has(lab)) return false;
  }
  return true;
}

function failsRollbackPlan(issue: JiraIssueAuditInput, labels: Set<string>): boolean {
  let isHighRisk = false;
  for (const lab of HIGH_RISK_LABELS) {
    if (labels.has(lab)) {
      isHighRisk = true;
      break;
    }
  }
  if (!isHighRisk) return false;
  return !ROLLBACK_RE.test(String(issue.descriptionText || ''));
}

export function evaluateSingleIssue(
  issue: JiraIssueAuditInput,
  partialPolicy?: Partial<ReleaseGuardPolicy>
): SingleIssueReadiness {
  const policy: ReleaseGuardPolicy = { ...DEFAULT_POLICY, ...(partialPolicy || {}) };
  const labels = normalizeLabels(issue.labels);
  const blockers: string[] = [];
  const warnings: string[] = [];

  if (policy.noOpenBlockers && isBlockerIssueOpen(issue)) {
    blockers.push('Open Blocker/Highest priority issue (SOC2 CC8.1 / ISO 27001 A.8.32).');
  }
  if (policy.noUnresolvedSecurityBugs && isSecurityBugOpen(issue, labels)) {
    blockers.push('Unresolved security/CVE/sev1 issue cannot ship (SOC2 CC7.1 / ISO 27001 A.8.8).');
  }
  if (policy.rollbackPlanOnHighRisk && failsRollbackPlan(issue, labels)) {
    blockers.push('High-risk change lacks a rollback/revert/backout plan in description.');
  }
  if (policy.allIssuesDone && issue.statusCategory !== 'done') {
    warnings.push(`Issue status is "${issue.statusName}" (not Done).`);
  }
  if (policy.allAssigned && !issue.assigneeAccountId) {
    warnings.push('Issue has no named assignee (SOC2 CC8.1 accountability).');
  }
  if (policy.hasDescriptionOrEvidence && !hasIssueEvidence(issue, labels)) {
    warnings.push('Add >=20 char description, PR/commit link, or qa-verified label.');
  }
  if (policy.separationOfDuties && failsSeparationOfDuties(issue, labels)) {
    warnings.push('Assignee equals reporter — attach PR link or peer-reviewed/qa-approved label.');
  }

  const rawScore = 100 - blockers.length * 30 - warnings.length * 10;
  const score = Math.max(0, Math.min(100, rawScore));
  return {
    key: issue.key,
    score,
    passed: blockers.length === 0 && warnings.length === 0,
    blockers,
    warnings,
  };
}

function stableSortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableSortKeys);
  if (value && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[k] = stableSortKeys((value as Record<string, unknown>)[k]);
    }
    return sorted;
  }
  return value;
}

export function computeReleaseAttestationHash(payload: {
  projectKey: string;
  versionName: string;
  releaseScore: number;
  verdict: ReleaseVerdict;
  issues: JiraIssueAuditInput[];
  gates: GateResult[];
  policyApplied: ReleaseGuardPolicy;
}): string {
  const canonical = JSON.stringify(
    stableSortKeys({
      projectKey: payload.projectKey,
      versionName: payload.versionName,
      releaseScore: payload.releaseScore,
      verdict: payload.verdict,
      policyApplied: payload.policyApplied,
      issues: payload.issues
        .map((i) => ({
          key: i.key,
          statusCategory: i.statusCategory,
          priorityName: i.priorityName,
          assigneeAccountId: i.assigneeAccountId,
          reporterAccountId: i.reporterAccountId,
          labels: [...(i.labels || [])].sort(),
        }))
        .sort((a, b) => a.key.localeCompare(b.key)),
      gates: payload.gates.map((g) => ({
        id: g.id,
        passed: g.passed,
        failedIssueKeys: [...g.failedIssueKeys].sort(),
      })),
    })
  );
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function evaluateReleaseReadiness(params: {
  projectKey: string;
  versionName: string;
  issues: JiraIssueAuditInput[];
  policy?: Partial<ReleaseGuardPolicy>;
  evaluatedAtIso?: string;
}): ReleaseReadinessReport {
  const policyApplied: ReleaseGuardPolicy = { ...DEFAULT_POLICY, ...(params.policy || {}) };
  const issues = params.issues || [];
  const doneIssues = issues.filter((i) => i.statusCategory === 'done').length;

  const failedOpenBlockers: string[] = [];
  const failedNotDone: string[] = [];
  const failedUnassigned: string[] = [];
  const failedEvidence: string[] = [];
  const failedSecurity: string[] = [];
  const failedSod: string[] = [];
  const failedRollback: string[] = [];

  for (const issue of issues) {
    const labels = normalizeLabels(issue.labels);
    if (policyApplied.noOpenBlockers && isBlockerIssueOpen(issue)) {
      failedOpenBlockers.push(issue.key);
    }
    if (policyApplied.allIssuesDone && issue.statusCategory !== 'done') {
      failedNotDone.push(issue.key);
    }
    if (policyApplied.allAssigned && !issue.assigneeAccountId) {
      failedUnassigned.push(issue.key);
    }
    if (policyApplied.hasDescriptionOrEvidence && !hasIssueEvidence(issue, labels)) {
      failedEvidence.push(issue.key);
    }
    if (policyApplied.noUnresolvedSecurityBugs && isSecurityBugOpen(issue, labels)) {
      failedSecurity.push(issue.key);
    }
    if (policyApplied.separationOfDuties && failsSeparationOfDuties(issue, labels)) {
      failedSod.push(issue.key);
    }
    if (policyApplied.rollbackPlanOnHighRisk && failsRollbackPlan(issue, labels)) {
      failedRollback.push(issue.key);
    }
  }

  const gates: GateResult[] = [
    {
      id: 'noOpenBlockers',
      title: 'Zero Open Blocker / Highest Issues',
      controlRef: 'SOC2 CC8.1 / ISO 27001 A.8.32',
      severity: 'blocker',
      passed: failedOpenBlockers.length === 0,
      failedIssueKeys: failedOpenBlockers,
      recommendation: 'Resolve or defer all Blocker/Highest/Critical issues before release.',
    },
    {
      id: 'noUnresolvedSecurityBugs',
      title: 'Zero Unresolved Security / CVE / Sev1 Bugs',
      controlRef: 'SOC2 CC7.1 / ISO 27001 A.8.8',
      severity: 'blocker',
      passed: failedSecurity.length === 0,
      failedIssueKeys: failedSecurity,
      recommendation: 'Patch and close all security, cve, vulnerability, or sev1 labeled items.',
    },
    {
      id: 'rollbackPlanOnHighRisk',
      title: 'Rollback Plan on High-Risk Changes',
      controlRef: 'SOC2 CC8.1 / ISO 27001 A.8.32',
      severity: 'blocker',
      passed: failedRollback.length === 0,
      failedIssueKeys: failedRollback,
      recommendation: 'Document explicit rollback, revert, or backout steps on migration/breaking changes.',
    },
    {
      id: 'allIssuesDone',
      title: 'All Release Issues Marked Done',
      controlRef: 'SOC2 CC8.1 Change Approval',
      severity: 'warning',
      passed: failedNotDone.length === 0,
      failedIssueKeys: failedNotDone,
      recommendation: 'Move remaining tickets to Done or push them to the next fixVersion.',
    },
    {
      id: 'allAssigned',
      title: 'Named Owner Assigned to Every Ticket',
      controlRef: 'SOC2 CC8.1 Accountability',
      severity: 'warning',
      passed: failedUnassigned.length === 0,
      failedIssueKeys: failedUnassigned,
      recommendation: 'Assign a responsible owner to every issue in this release.',
    },
    {
      id: 'hasDescriptionOrEvidence',
      title: 'Change Description or PR/QA Evidence Present',
      controlRef: 'SOC2 CC8.1 Evidence Trail',
      severity: 'warning',
      passed: failedEvidence.length === 0,
      failedIssueKeys: failedEvidence,
      recommendation: 'Include >=20 char description, PR/commit URL, or qa-verified label.',
    },
    {
      id: 'separationOfDuties',
      title: 'Separation of Duties (Peer / QA Review)',
      controlRef: 'SOC2 CC6.1 / ISO 27001 A.5.3',
      severity: 'warning',
      passed: failedSod.length === 0,
      failedIssueKeys: failedSod,
      recommendation: 'Require peer-reviewed / qa-approved label or linked PR when assignee == reporter.',
    },
  ];

  const weights: Record<keyof ReleaseGuardPolicy, number> = {
    noOpenBlockers: 20,
    noUnresolvedSecurityBugs: 20,
    rollbackPlanOnHighRisk: 15,
    allIssuesDone: 15,
    allAssigned: 10,
    hasDescriptionOrEvidence: 10,
    separationOfDuties: 10,
  };

  let score = 0;
  let hasBlockerFailure = false;
  let hasWarningFailure = false;

  for (const g of gates) {
    if (g.passed) {
      score += weights[g.id];
    } else if (g.severity === 'blocker') {
      hasBlockerFailure = true;
    } else {
      hasWarningFailure = true;
    }
  }

  const verdict: ReleaseVerdict = hasBlockerFailure
    ? 'BLOCKED_NONCOMPLIANT'
    : hasWarningFailure
      ? 'HOLD_WARNING'
      : 'READY_TO_SHIP';

  const attestationSha256 = computeReleaseAttestationHash({
    projectKey: params.projectKey,
    versionName: params.versionName,
    releaseScore: score,
    verdict,
    issues,
    gates,
    policyApplied,
  });

  return {
    projectKey: params.projectKey,
    versionName: params.versionName,
    evaluatedAtIso: params.evaluatedAtIso || new Date().toISOString(),
    totalIssues: issues.length,
    doneIssues,
    releaseScore: score,
    verdict,
    gates,
    attestationSha256,
    policyApplied,
  };
}

function csvSafeCell(value: unknown): string {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildAuditEvidenceCsv(report: ReleaseReadinessReport): string {
  const rows: unknown[][] = [
    ['Project', 'Release Version', 'Verdict', 'Score', 'Gate ID', 'Control Ref', 'Severity', 'Status', 'Failed Issue Keys', 'Attestation SHA-256'],
  ];
  for (const g of report.gates) {
    rows.push([
      report.projectKey,
      report.versionName,
      report.verdict,
      report.releaseScore,
      g.id,
      g.controlRef,
      g.severity,
      g.passed ? 'PASS' : 'FAIL',
      g.failedIssueKeys.join('; '),
      report.attestationSha256,
    ]);
  }
  return rows.map((r) => r.map(csvSafeCell).join(',')).join('\n') + '\n';
}

export function buildAuditEvidenceMarkdown(report: ReleaseReadinessReport): string {
  const lines = [
    `# ReleaseGuard SOC2 / ISO-27001 Release Sign-Off`,
    ``,
    `- **Project / Version:** \`${report.projectKey}\` / \`${report.versionName}\``,
    `- **Verdict:** **${report.verdict}** (${report.releaseScore}/100)`,
    `- **Issues Done:** ${report.doneIssues}/${report.totalIssues}`,
    `- **Evaluated At:** ${report.evaluatedAtIso}`,
    `- **Attestation SHA-256:** \`${report.attestationSha256}\``,
    ``,
    `| Gate | Control Ref | Severity | Status | Failed Issues |`,
    `| --- | --- | --- | --- | --- |`,
  ];
  for (const g of report.gates) {
    lines.push(
      `| ${g.title} | ${g.controlRef} | ${g.severity.toUpperCase()} | ${g.passed ? 'PASS' : 'FAIL'} | ${
        g.failedIssueKeys.length ? g.failedIssueKeys.join(', ') : '—'
      } |`
    );
  }
  return lines.join('\n') + '\n';
}

export const DEMO_RELEASE_ISSUES: JiraIssueAuditInput[] = [
  {
    key: 'CORE-101',
    summary: 'Migrate OAuth token vault to KMS key rotation',
    statusName: 'Done',
    statusCategory: 'done',
    priorityName: 'High',
    issueType: 'Story',
    assigneeAccountId: 'acc-eng-1',
    assigneeDisplayName: 'Rami K.',
    reporterAccountId: 'acc-pm-1',
    labels: ['security', 'migration'],
    descriptionText: 'Added KMS envelope rotation. Rollback plan: revert deployment flag KMS_V2=false and replay backup key.',
    hasLinkedPrOrEvidence: true,
  },
  {
    key: 'CORE-102',
    summary: 'Implement rate-limit headers on billing API',
    statusName: 'Done',
    statusCategory: 'done',
    priorityName: 'Medium',
    issueType: 'Task',
    assigneeAccountId: 'acc-eng-2',
    assigneeDisplayName: 'Nadia S.',
    reporterAccountId: 'acc-eng-2',
    labels: ['peer-reviewed', 'qa-verified'],
    descriptionText: 'Added X-RateLimit-Remaining and Retry-After headers with integration test coverage.',
    hasLinkedPrOrEvidence: true,
  },
  {
    key: 'CORE-103',
    summary: 'Fix CSV formula injection in audit export',
    statusName: 'Done',
    statusCategory: 'done',
    priorityName: 'Highest',
    issueType: 'Bug',
    assigneeAccountId: 'acc-eng-1',
    assigneeDisplayName: 'Rami K.',
    reporterAccountId: 'acc-sec-1',
    labels: ['security', 'qa-verified'],
    descriptionText: 'Escaped leading =, +, -, @ characters in exported CSV cells https://github.com/org/repo/pull/412.',
    hasLinkedPrOrEvidence: true,
  },
  {
    key: 'CORE-104',
    summary: 'Update Stripe webhook idempotency index',
    statusName: 'Done',
    statusCategory: 'done',
    priorityName: 'Medium',
    issueType: 'Task',
    assigneeAccountId: 'acc-eng-3',
    assigneeDisplayName: 'Omar T.',
    reporterAccountId: 'acc-pm-1',
    labels: ['db-schema'],
    descriptionText: 'Added composite unique index on event_id. Rollback: drop index idx_evt_unique via down migration.',
    hasLinkedPrOrEvidence: true,
  },
  {
    key: 'CORE-105',
    summary: 'Add accessibility labels to release sign-off dialog',
    statusName: 'Done',
    statusCategory: 'done',
    priorityName: 'Low',
    issueType: 'Story',
    assigneeAccountId: 'acc-eng-2',
    assigneeDisplayName: 'Nadia S.',
    reporterAccountId: 'acc-pm-1',
    labels: ['qa-verified'],
    descriptionText: 'Verified keyboard focus trap and ARIA labels across Chromium and Safari.',
    hasLinkedPrOrEvidence: true,
  },
];
