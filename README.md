# MailAuth Audit — SPF 10-Lookup, DMARC, DKIM & MTA-STS Grader (CLI + REST + MCP)

[![Live Web Checker](https://img.shields.io/badge/Web%20Checker-Live-10b981)](https://mailauth-api.getlancreations.workers.dev)
[![RapidAPI](https://img.shields.io/badge/API-RapidAPI%20Hub-3b82f6)](https://rapidapi.com/SamGetlan/api/mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts)
[![Apify Store](https://img.shields.io/badge/Apify%20Actor-Pay%20Per%20Event-ff9012)](https://apify.com/getlan_creations/mailauth-audit)

Deterministic email deliverability and authentication auditor running on Cloudflare edge DNS-over-HTTPS.

- **Free Interactive Web Checker:** https://mailauth-api.getlancreations.workers.dev
- **Hosted REST API (Free tier + Bulk 25 domains/call):** https://rapidapi.com/SamGetlan/api/mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts
- **No-Code / Bulk / AI Agent (MCP) on Apify Store:** https://apify.com/getlan_creations/mailauth-audit
- **OpenAPI 3.0 Spec:** https://mailauth-api.getlancreations.workers.dev/openapi.json

## What It Audits

- **SPF (RFC 7208):** Full recursive `include:` / `redirect=` tree walk, exact DNS lookup count against the hard **10-lookup PermError limit**, void lookup counter (max 2), circular include loop detection, `+all`/`?all`/deprecated `ptr` detection.
- **DMARC (RFC 7489):** Policy enforcement (`none`/`quarantine`/`reject`), subdomain policy (`sp`), `pct`, `adkim`/`aspf` alignment, `rua`/`ruf` URI validation.
- **DKIM:** Automatic provider-aware selector probing + custom selectors, ASN.1 DER public key bit-length estimation (`1024-bit` vs `2048-bit` RSA, `Ed25519`), revoked & testing-mode flags.
- **MTA-STS (RFC 8461) & TLS-RPT (RFC 8460):** Resolves `_mta-sts`, fetches `.well-known/mta-sts.txt` (enforcing no-redirect compliance), validates single-label wildcard MX alignment against live MX hosts.
- **BIMI, MX Provider Detection, DNSSEC & CAA:** Identifies Google Workspace, Microsoft 365, Proton, Fastmail, Zoho, Mimecast, Proofpoint, and generates **copy-paste DNS fix records**.

## Quick Start: CI/CD CLI (Zero Dependencies)

Run in any terminal or GitHub Actions workflow to fail CI if your sending domain drops below a threshold:

```bash
node cli/mailauth-audit.mjs stripe.com --fail-under 80
```

## REST API Usage (via RapidAPI)

```bash
curl "https://mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts.p.rapidapi.com/v1/audit?domain=stripe.com" \
  -H "X-RapidAPI-Key: YOUR_RAPIDAPI_KEY" \
  -H "X-RapidAPI-Host: mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts.p.rapidapi.com"
```

### Bulk Audit (Up to 25 Domains per Request — Pro+)

```bash
curl -X POST "https://mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts.p.rapidapi.com/v1/audit/bulk" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Key: YOUR_RAPIDAPI_KEY" \
  -d '{"domains": ["stripe.com", "github.com", "cloudflare.com"]}'
```

## License

MIT
