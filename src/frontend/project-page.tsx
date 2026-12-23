import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Button,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Lozenge,
  SectionMessage,
  Select,
  Stack,
  Text,
} from '@forge/react';
import { invoke, view } from '@forge/bridge';
import type { ReleaseReadinessReport } from '../core/audit-engine';

interface VersionOption {
  label: string;
  value: string;
}

interface SignOffRecord {
  attestationSha256: string;
  signedByAccountId: string;
  signedAtIso: string;
  verdict: string;
  releaseScore: number;
}

interface AuditPayload {
  report: ReleaseReadinessReport;
  csv: string;
  markdown: string;
  lastSignOff: SignOffRecord | null;
}

function verdictAppearance(verdict: string): 'success' | 'moved' | 'removed' {
  if (verdict === 'READY_TO_SHIP') return 'success';
  if (verdict === 'HOLD_WARNING') return 'moved';
  return 'removed';
}

function ProjectAuditApp() {
  const [projectKey, setProjectKey] = useState('CORE');
  const [versions, setVersions] = useState<VersionOption[]>([]);
  const [selectedVersion, setSelectedVersion] = useState<VersionOption | null>(null);
  const [auditData, setAuditData] = useState<AuditPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [signing, setSigning] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    (async () => {
      try {
        const ctx = await view.getContext();
        const pk = String(ctx?.extension?.project?.key || 'CORE');
        setProjectKey(pk);
        const resp = (await invoke('getProjectVersions', { projectKey: pk })) as {
          versions?: Array<{ id: string; name: string }>;
        };
        const opts = (resp?.versions || []).map((v) => ({ label: v.name, value: v.id }));
        setVersions(opts);
        if (opts.length > 0) setSelectedVersion(opts[0]);
      } catch {
        setErrorMsg('Could not load Jira versions; click Load Demo Audit to preview.');
      }
    })();
  }, []);

  async function runAudit(demo: boolean) {
    setErrorMsg('');
    setLoading(true);
    try {
      const payload = (await invoke('auditReleaseVersion', {
        projectKey,
        versionId: demo ? 'demo' : selectedVersion?.value || '',
        versionName: demo ? 'Demo v2.4.0' : selectedVersion?.label || 'Demo v2.4.0',
        demo,
      })) as AuditPayload;
      setAuditData(payload);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Audit failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleSignOff() {
    if (!auditData?.report) return;
    setSigning(true);
    setErrorMsg('');
    try {
      const res = (await invoke('recordSignOff', {
        projectKey: auditData.report.projectKey,
        versionId: selectedVersion?.value || 'demo',
        versionName: auditData.report.versionName,
        attestationSha256: auditData.report.attestationSha256,
        verdict: auditData.report.verdict,
        releaseScore: auditData.report.releaseScore,
      })) as { signOff: SignOffRecord };
      setAuditData({ ...auditData, lastSignOff: res.signOff });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to store sign-off.');
    } finally {
      setSigning(false);
    }
  }

  const head = {
    cells: [
      { key: 'gate', content: 'Compliance Gate' },
      { key: 'control', content: 'Control Ref' },
      { key: 'severity', content: 'Severity' },
      { key: 'status', content: 'Status' },
      { key: 'failed', content: 'Failed Issues' },
    ],
  };

  const rows = (auditData?.report.gates || []).map((g) => ({
    key: g.id,
    cells: [
      { key: 'gate', content: g.title },
      { key: 'control', content: g.controlRef },
      { key: 'severity', content: <Lozenge appearance={g.severity === 'blocker' ? 'removed' : 'moved'}>{g.severity.toUpperCase()}</Lozenge> },
      { key: 'status', content: <Lozenge appearance={g.passed ? 'success' : 'removed'}>{g.passed ? 'PASS' : 'FAIL'}</Lozenge> },
      { key: 'failed', content: g.failedIssueKeys.length ? g.failedIssueKeys.join(', ') : '—' },
    ],
  }));

  return (
    <Stack space="space.200">
      <Heading as="h2">ReleaseGuard — SOC2 &amp; ISO-27001 Release Audit ({projectKey})</Heading>
      <Text>Runs 100% natively on Atlassian Forge (zero external data egress).</Text>

      {errorMsg && (
        <SectionMessage appearance="warning">
          <Text>{errorMsg}</Text>
        </SectionMessage>
      )}

      <Inline space="space.150" alignBlock="end">
        {versions.length > 0 && (
          <Select
            options={versions}
            value={selectedVersion || undefined}
            onChange={(opt) => setSelectedVersion(opt as VersionOption)}
            placeholder="Select release version"
          />
        )}
        <Button appearance="primary" isDisabled={loading} onClick={() => runAudit(false)}>
          {loading ? 'Running Audit…' : 'Run Release Audit'}
        </Button>
        <Button appearance="default" isDisabled={loading} onClick={() => runAudit(true)}>
          Load Demo Audit
        </Button>
      </Inline>

      {auditData && (
        <Stack space="space.200">
          <SectionMessage appearance={auditData.report.verdict === 'READY_TO_SHIP' ? 'success' : auditData.report.verdict === 'HOLD_WARNING' ? 'warning' : 'error'}>
            <Inline space="space.100" alignBlock="center">
              <Lozenge appearance={verdictAppearance(auditData.report.verdict)}>
                {auditData.report.verdict}
              </Lozenge>
              <Text>
                Score: {auditData.report.releaseScore}/100 · Issues Done: {auditData.report.doneIssues}/{auditData.report.totalIssues}
              </Text>
            </Inline>
          </SectionMessage>

          <DynamicTable head={head} rows={rows} isFixedSize={false} />

          <Inline space="space.150" alignBlock="center">
            <Button appearance="primary" isDisabled={signing} onClick={handleSignOff}>
              {signing ? 'Signing…' : 'Record Immutable SHA-256 Sign-Off'}
            </Button>
            {auditData.lastSignOff && (
              <Text>
                Last signed: {auditData.lastSignOff.signedAtIso} ({auditData.lastSignOff.attestationSha256.slice(0, 12)}…)
              </Text>
            )}
          </Inline>

          <Heading as="h3">Auditor Evidence (Markdown)</Heading>
          <CodeBlock language="markdown" text={auditData.markdown} />

          <Heading as="h3">Auditor Evidence (CSV)</Heading>
          <CodeBlock language="text" text={auditData.csv} />
        </Stack>
      )}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectAuditApp />
  </React.StrictMode>
);
