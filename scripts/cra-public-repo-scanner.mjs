// V1 Public-Trigger Distress Scanner (Read-Only):
// Checks public GitHub repos for missing SECURITY.md / Art. 14 ENISA SLA and missing SBOM workflow.
// Usage: node scripts/cra-public-repo-scanner.mjs owner1/repo1 owner2/repo2

const repos = process.argv.slice(2);
if (repos.length === 0) {
  console.log('Usage: node scripts/cra-public-repo-scanner.mjs owner/repo [owner/repo ...]');
  process.exit(0);
}

const headers = {
  'User-Agent': 'ReleaseGuard-CRA-Scanner/1.0',
  Accept: 'application/vnd.github+json',
  ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
};

async function checkRepo(slug) {
  const secUrl = `https://api.github.com/repos/${slug}/contents/SECURITY.md`;
  const wfUrl = `https://api.github.com/repos/${slug}/contents/.github/workflows`;
  const [secRes, wfRes] = await Promise.all([
    fetch(secUrl, { headers }).catch(() => null),
    fetch(wfUrl, { headers }).catch(() => null),
  ]);
  const hasSecurityMd = Boolean(secRes && secRes.ok);
  let hasSbomWorkflow = false;
  if (wfRes && wfRes.ok) {
    const files = await wfRes.json().catch(() => []);
    hasSbomWorkflow = Array.isArray(files) && files.some((f) => /sbom|cyclonedx|spdx|syft|trivy|cra/i.test(f.name || ''));
  }
  return {
    repo: slug,
    hasSecurityMd,
    hasSbomWorkflow,
    gapScore: (hasSecurityMd ? 0 : 50) + (hasSbomWorkflow ? 0 : 50),
    preAuditLink: `https://schengenaudit.app/en/cra-gate?repo=${encodeURIComponent(slug)}`,
  };
}

const results = await Promise.all(repos.map(checkRepo));
console.log(JSON.stringify({ scannedAt: new Date().toISOString(), results }, null, 2));
