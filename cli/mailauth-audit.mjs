#!/usr/bin/env node
/**
 * mailauth-audit CLI — Lightweight domain email auth checker for terminals & CI/CD.
 * Uses the hosted MailAuth Audit API (or local dev URL via MAILAUTH_API_URL).
 *
 * Usage:
 *   node mailauth-audit.mjs stripe.com [--selectors google,selector1] [--fail-under 80] [--json]
 */

const args = process.argv.slice(2);
const domain = args.find((a) => !a.startsWith("--"));

if (!domain || args.includes("--help") || args.includes("-h")) {
  console.log(`Usage: mailauth-audit <domain> [options]

Options:
  --selectors <list>   Comma-separated DKIM selectors (e.g. google,selector1)
  --fail-under <num>   Exit with code 1 if score is below <num> (great for CI)
  --json               Print raw JSON report
  --api-url <url>      Override API base URL (default: MAILAUTH_API_URL env)
`);
  process.exit(domain ? 0 : 1);
}

function getFlag(name) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : undefined;
}

const apiBase = (getFlag("--api-url") || process.env.MAILAUTH_API_URL || "https://mailauth-api.getlancreations.workers.dev").replace(/\/$/, "");
const apiKey = process.env.MAILAUTH_API_KEY || process.env.RAPIDAPI_KEY;
const selectors = getFlag("--selectors");
const failUnder = Number.parseInt(getFlag("--fail-under") || "0", 10);
const jsonMode = args.includes("--json");

const endpoint = apiKey ? "/v1/audit" : "/api/demo/audit";
const params = new URLSearchParams({ domain });
if (selectors) params.set("selectors", selectors);

const headers = {};
if (apiKey) {
  headers["X-API-Key"] = apiKey;
  headers["X-RapidAPI-Key"] = apiKey;
}

const res = await fetch(`${apiBase}${endpoint}?${params.toString()}`, { headers });
const data = await res.json();

if (!res.ok) {
  console.error(`Error (${res.status}): ${data.error || "Audit failed"}`);
  process.exit(2);
}

if (jsonMode) {
  console.log(JSON.stringify(data, null, 2));
} else {
  console.log(`\nMailAuth Audit: ${data.domain}`);
  console.log(`Score: ${data.score}/100 (${data.grade}) | Risk: ${data.deliverability_risk.toUpperCase()}`);
  console.log(`SPF: ${data.checks.spf.found ? `${data.checks.spf.dns_lookups}/10 lookups (${data.checks.spf.all_qualifier || "none"}all)` : "MISSING"}`);
  console.log(`DMARC: ${data.checks.dmarc.found ? `p=${data.checks.dmarc.policy} (pct=${data.checks.dmarc.percentage})` : "MISSING"}`);
  console.log(`DKIM: ${data.checks.dkim.valid_key_found ? `${data.checks.dkim.strongest_key_bits}-bit` : "not detected on common selectors"}`);
  console.log(`MTA-STS: ${data.checks.mta_sts.mode || "none"} | TLS-RPT: ${data.checks.tls_rpt.found ? "yes" : "no"}`);
  if (data.issues.length > 0) {
    console.log(`\nIssues (${data.issues.length}):`);
    for (const issue of data.issues) {
      console.log(`  [${issue.severity.toUpperCase()}] ${issue.title}`);
      console.log(`    Fix: ${issue.remediation}`);
    }
  }
  console.log("");
}

if (failUnder > 0 && data.score < failUnder) {
  console.error(`FAIL: Score ${data.score} is below threshold ${failUnder}`);
  process.exit(1);
}
