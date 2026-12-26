# ReleaseGuard EU CRA SBOM/VEX Gate

Deterministic CI/CD compliance gate for the **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** — validating **CycloneDX (1.4–1.6)** / **SPDX (2.2–2.3)** SBOMs, **Article 14 `SECURITY.md`** disclosure SLAs (`24h` early warning / `72h` ENISA CSIRT notification), and **VEX** vulnerability mitigation status with a reproducible **SHA-256 attestation hash**.

> **Regulatory Timeline:**
> - **Sep 11, 2026 (Live Now):** Article 14 actively exploited vulnerability reporting (`24h` / `72h` ENISA SLA).
> - **Dec 11, 2027:** Full SBOM & CE-marking obligations (`Art. 64` fines up to `€15M` or `2.5%` global annual turnover).

---

## Quick Start (GitHub Actions)

```yaml
name: EU CRA Compliance Gate
on:
  pull_request:
  push:
    branches: [ main ]

jobs:
  cra-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run ReleaseGuard EU CRA SBOM/VEX Gate
        id: cra
        uses: obieda01/releaseguard-forge@v1.0.0
        with:
          sbom-path: 'sbom.cdx.json'
          security-md-path: 'SECURITY.md'
          product-name: 'my-product'
          version: ${{ github.ref_name }}
          fail-on-blocker: 'true'
          # Optional Pro/Org key for Annex VII technical documentation export:
          # license-key: ${{ secrets.RELEASEGUARD_LICENSE_KEY }}

      - name: Print CRA Verdict
        run: |
          echo "Verdict: ${{ steps.cra.outputs.verdict }}"
          echo "Score: ${{ steps.cra.outputs.score }}/100"
          echo "Attestation SHA-256: ${{ steps.cra.outputs.attestation-sha256 }}"
```

---

## Deterministic 100-Point Scoring Rubric

| Check ID | Weight | Severity | What Is Validated |
|---|---:|---|---|
| `sbom_machine_readable` | 30 | **Blocker** | Valid CycloneDX `1.4–1.6` or SPDX `2.2–2.3` JSON with `>= 1` component |
| `art14_security_md` | 25 | **Blocker** | `SECURITY.md` (`>= 40` chars) with contact email/URL and Art. 14 `24h`/`72h`/ENISA/CSIRT SLA |
| `vex_no_unmitigated` | 25 | **Blocker** | Zero unmitigated `CRITICAL`/`HIGH` CVEs (requires VEX `not_affected` or `resolved`) |
| `sbom_purl_completeness` | 10 | Warning | `>= 80%` of components include valid `pkg:` PURL and version string |
| `sbom_supplier` | 10 | Warning | Supplier/Author/Creator metadata present |

**Verdicts:** `CRA_READY` (pass) · `CRA_HOLD_WARNING` (non-blocking warnings) · `CRA_BLOCKED_NONCOMPLIANT` (fails CI step when `fail-on-blocker: 'true'`).

---

## Inputs & Outputs

### Inputs
| Name | Required | Default | Description |
|---|---|---|---|
| `sbom-path` | **Yes** | — | Path to CycloneDX (`1.4–1.6`) or SPDX (`2.2–2.3`) JSON SBOM |
| `security-md-path` | No | `SECURITY.md` | Path to `SECURITY.md` with contact & Art. 14 SLA |
| `product-name` | No | Repo name | Product name included in the SHA-256 attestation |
| `version` | No | Ref name | Release version tag |
| `license-key` | No | `''` | Optional Pro/Org license key (`RG-CRA-...`) for Annex VII JSON export |
| `fail-on-blocker` | No | `'true'` | Exit code `1` on `CRA_BLOCKED_NONCOMPLIANT` |

### Outputs
| Name | Description |
|---|---|
| `verdict` | `CRA_READY` \| `CRA_HOLD_WARNING` \| `CRA_BLOCKED_NONCOMPLIANT` |
| `score` | Deterministic score (`0–100`) |
| `attestation-sha256` | SHA-256 digest of release compliance metadata |

---

## Upgrade to Pro / Org (Browser Pre-Audit & Annex VII Export)

- **Free Tier:** Unlimited public/private CI pre-audits via this Action.
- **Team (`$49/mo`) & Org (`$149/mo`):** Automated Annex VII technical dossier export, license keys (`RG-CRA-...`), and PR-blocking policy kits → **[schengenaudit.app/en/cra-gate](https://schengenaudit.app/en/cra-gate)**

Zero code or SBOM contents leave your GitHub runner.

---

## Companion: ReleaseGuard for Jira Cloud (Atlassian Forge)

This repository also contains the native Atlassian Forge **SOC2 CC8.1 / ISO-27001 A.8.32** Jira release readiness auditor (`Runs on Atlassian`, `$0` external egress). See [ATLASSIAN_MARKETPLACE_LISTING.md](./ATLASSIAN_MARKETPLACE_LISTING.md).

## Local Development

```powershell
npm install
npm run typecheck
npm test
```

## License

MIT © 2026 Ahmad Obiedat / Studio Fleet
