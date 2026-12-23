# ReleaseGuard — Atlassian Marketplace Listing & 0%-Fee Launch Pack

## 1. Partner Economics (`alakmo8@gmail.com`)
- **Commission:** **0% Atlassian Marketplace revenue share** on your first **$1,000,000** lifetime revenue.
- **Hosting Cost:** **`$0.00/mo`** (native **"Runs on Atlassian"** Forge `nodejs22.x` + Forge Storage — zero external servers or data egress).
- **Pricing Model:** Paid via Atlassian — **$2.00 / Jira seat / month** (Cloud Tiered) + **30-day free trial** (`200`-seat team = **`$400/mo` recurring** handled & invoiced automatically by Atlassian, including global VAT/W-8BEN!).

## 2. 3-Command Deploy (Under `alakmo8@gmail.com`)
```powershell
Set-Location C:\dev\releaseguard-forge
npx @forge/cli login
npx @forge/cli register   # Replaces placeholder app.id in manifest.yml
npx @forge/cli deploy -e production
npx @forge/cli install -e production --site <your-site>.atlassian.net
```

## 3. Marketplace Listing Copy
- **App Name:** `ReleaseGuard — SOC2 & ISO-27001 Release Audit`
- **Tagline (63 chars):** `Zero-egress Jira release readiness gates & SHA-256 audit proofs`
- **Categories:** `Compliance`, `Release Management`, `IT & Helpdesk`
- **Summary:**
  ReleaseGuard audits every Jira Cloud `fixVersion` against 7 deterministic SOC2 CC8.1 / ISO-27001 A.8.32 gates right inside Jira: open blockers, unresolved security/CVE bugs, rollback plans on high-risk changes, named owners, PR/QA evidence trails, and separation of duties. Records immutable SHA-256 sign-off digests inside Forge Storage and exports auditor-ready CSV & Markdown evidence.
- **Security Questionnaire Answers:**
  - *Does this app transmit or store customer data outside Atlassian?* **No** (`permissions.external` is empty — qualifies for the **Runs on Atlassian** badge).
  - *What scopes does it request?* `read:jira-work`, `read:jira-user`, `storage:app` (read-only Jira + Forge Storage).
