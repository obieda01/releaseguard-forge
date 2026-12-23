import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Lozenge, SectionMessage, Stack, Text } from '@forge/react';
import { invoke, view } from '@forge/bridge';
import type { SingleIssueReadiness } from '../core/audit-engine';

function IssueReadinessPanel() {
  const [data, setData] = useState<SingleIssueReadiness | null>(null);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    (async () => {
      try {
        const ctx = await view.getContext();
        const issueKey = String(ctx?.extension?.issue?.key || '');
        const res = (await invoke('getIssueReadiness', { issueKey })) as SingleIssueReadiness;
        setData(res);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to evaluate issue readiness.');
      }
    })();
  }, []);

  if (errorMsg) {
    return (
      <SectionMessage appearance="warning">
        <Text>{errorMsg}</Text>
      </SectionMessage>
    );
  }

  if (!data) {
    return <Text>Checking SOC2 &amp; ISO-27001 controls…</Text>;
  }

  return (
    <Stack space="space.100">
      <Lozenge appearance={data.blockers.length > 0 ? 'removed' : data.warnings.length > 0 ? 'moved' : 'success'}>
        {data.blockers.length > 0 ? 'BLOCKED' : data.warnings.length > 0 ? 'WARNING' : 'READY'} · {data.score}/100
      </Lozenge>
      {data.blockers.map((b, idx) => (
        <Text key={`b-${idx}`}>Blocker: {b}</Text>
      ))}
      {data.warnings.map((w, idx) => (
        <Text key={`w-${idx}`}>Warning: {w}</Text>
      ))}
      {data.passed && <Text>All SOC2 CC8.1 / ISO-27001 A.8.32 controls satisfied.</Text>}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <IssueReadinessPanel />
  </React.StrictMode>
);
