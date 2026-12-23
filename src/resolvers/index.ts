import Resolver from '@forge/resolver';
import api, { route, storage } from '@forge/api';
import {
  buildAuditEvidenceCsv,
  buildAuditEvidenceMarkdown,
  DEMO_RELEASE_ISSUES,
  evaluateReleaseReadiness,
  evaluateSingleIssue,
  type IssueStatusCategory,
  type JiraIssueAuditInput,
  type ReleaseReadinessReport,
} from '../core/audit-engine';

const resolver = new Resolver();

interface RawAdfNode {
  type?: string;
  text?: string;
  attrs?: { url?: string; href?: string };
  content?: RawAdfNode[];
}

function adfToPlainText(node: unknown): string {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (typeof node !== 'object') return '';
  const n = node as RawAdfNode;
  const parts: string[] = [];
  if (n.text) parts.push(n.text);
  if (n.attrs?.url) parts.push(n.attrs.url);
  if (n.attrs?.href) parts.push(n.attrs.href);
  if (Array.isArray(n.content)) {
    for (const child of n.content) {
      const t = adfToPlainText(child);
      if (t) parts.push(t);
    }
  }
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

function mapStatusCategory(rawKey: string | undefined): IssueStatusCategory {
  const k = String(rawKey || '').toLowerCase();
  if (k === 'done') return 'done';
  if (k === 'indeterminate' || k === 'in_progress') return 'indeterminate';
  return 'new';
}

interface RawJiraIssue {
  key: string;
  fields?: {
    summary?: string;
    status?: { name?: string; statusCategory?: { key?: string } };
    priority?: { name?: string };
    issuetype?: { name?: string };
    assignee?: { accountId?: string; displayName?: string } | null;
    reporter?: { accountId?: string } | null;
    labels?: string[];
    description?: unknown;
    updated?: string;
  };
}

function normalizeJiraIssue(raw: RawJiraIssue): JiraIssueAuditInput {
  const f = raw.fields || {};
  const descText = adfToPlainText(f.description);
  return {
    key: raw.key,
    summary: String(f.summary || ''),
    statusName: String(f.status?.name || 'To Do'),
    statusCategory: mapStatusCategory(f.status?.statusCategory?.key),
    priorityName: String(f.priority?.name || 'Medium'),
    issueType: String(f.issuetype?.name || 'Task'),
    assigneeAccountId: f.assignee?.accountId || null,
    assigneeDisplayName: f.assignee?.displayName || null,
    reporterAccountId: f.reporter?.accountId || null,
    labels: Array.isArray(f.labels) ? f.labels : [],
    descriptionText: descText,
    updatedAt: f.updated,
  };
}

function sanitizeJqlToken(raw: string): string {
  return String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '');
}

resolver.define('getProjectVersions', async (req) => {
  const projectKey = sanitizeJqlToken(String(req.payload?.projectKey || req.context?.extension?.project?.key || ''));
  if (!projectKey) return { versions: [] };
  const res = await api.asUser().requestJira(route`/rest/api/3/project/${projectKey}/versions`);
  if (!res.ok) return { versions: [], error: `Jira HTTP ${res.status}` };
  const versions = (await res.json()) as Array<{
    id: string;
    name: string;
    released?: boolean;
    releaseDate?: string;
  }>;
  return { versions: Array.isArray(versions) ? versions : [] };
});

resolver.define('auditReleaseVersion', async (req) => {
  const projectKey = sanitizeJqlToken(String(req.payload?.projectKey || req.context?.extension?.project?.key || 'CORE'));
  const versionId = sanitizeJqlToken(String(req.payload?.versionId || ''));
  const versionName = String(req.payload?.versionName || 'Demo v2.4.0');
  const useDemo = Boolean(req.payload?.demo);

  let issues: JiraIssueAuditInput[] = DEMO_RELEASE_ISSUES;
  if (!useDemo && versionId) {
    const jql = `project = "${projectKey}" AND fixVersion = "${versionId}"`;
    const res = await api.asUser().requestJira(route`/rest/api/3/search/jql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jql,
        maxResults: 100,
        fields: [
          'summary',
          'status',
          'priority',
          'issuetype',
          'assignee',
          'reporter',
          'labels',
          'description',
          'updated',
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(`Failed to fetch release issues via /rest/api/3/search/jql (HTTP ${res.status}).`);
    }
    const data = (await res.json()) as { issues?: RawJiraIssue[] };
    issues = Array.isArray(data.issues) ? data.issues.map(normalizeJiraIssue) : [];
  }

  const report: ReleaseReadinessReport = evaluateReleaseReadiness({
    projectKey,
    versionName,
    issues,
  });
  const signOffKey = `signoff:${projectKey}:${versionId || 'demo'}`;
  const lastSignOff = await storage.get(signOffKey);

  return {
    report,
    csv: buildAuditEvidenceCsv(report),
    markdown: buildAuditEvidenceMarkdown(report),
    lastSignOff: lastSignOff || null,
  };
});

resolver.define('recordSignOff', async (req) => {
  const projectKey = sanitizeJqlToken(String(req.payload?.projectKey || ''));
  const versionId = sanitizeJqlToken(String(req.payload?.versionId || 'demo'));
  const versionName = String(req.payload?.versionName || '');
  const attestationSha256 = String(req.payload?.attestationSha256 || '');
  const verdict = String(req.payload?.verdict || '');
  const releaseScore = Number(req.payload?.releaseScore ?? 0);

  if (!projectKey || !/^[a-f0-9]{64}$/.test(attestationSha256)) {
    throw new Error('Valid projectKey and 64-char SHA-256 attestation digest required.');
  }

  const record = {
    projectKey,
    versionId,
    versionName,
    attestationSha256,
    verdict,
    releaseScore,
    signedByAccountId: String(req.context?.accountId || 'unknown'),
    signedAtIso: new Date().toISOString(),
  };

  await storage.set(`signoff:${projectKey}:${versionId}`, record);
  return { ok: true, signOff: record };
});

resolver.define('getIssueReadiness', async (req) => {
  const issueKey = sanitizeJqlToken(String(req.payload?.issueKey || req.context?.extension?.issue?.key || ''));
  if (!issueKey) {
    return evaluateSingleIssue(DEMO_RELEASE_ISSUES[0]);
  }
  const res = await api
    .asUser()
    .requestJira(
      route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority,issuetype,assignee,reporter,labels,description,updated`
    );
  if (!res.ok) {
    throw new Error(`Jira issue lookup failed (HTTP ${res.status}).`);
  }
  const raw = (await res.json()) as RawJiraIssue;
  return evaluateSingleIssue(normalizeJiraIssue(raw));
});

export const handler = resolver.getDefinitions();

/**
 * Jira Workflow Validator entrypoint — blocks transition to Done/Released when critical SOC2 blockers exist.
 */
export const validateTransition = async (event: { issue?: RawJiraIssue }) => {
  if (!event?.issue?.key) {
    return { result: true };
  }
  const normalized = normalizeJiraIssue(event.issue);
  // Treat the transitioning issue as 'done' for status check while strictly checking security/rollback/evidence controls
  const result = evaluateSingleIssue({ ...normalized, statusCategory: 'done' });
  if (result.blockers.length > 0) {
    return {
      result: false,
      errorMessage: `ReleaseGuard SOC2 Gate blocked transition: ${result.blockers.join(' ')}`,
    };
  }
  return { result: true };
};
