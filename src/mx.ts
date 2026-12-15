import type { AuditIssue, DnsResolver, MxAuditResult, MxRecord } from "./types.js";

const PROVIDER_PATTERNS: Array<{ name: string; pattern: RegExp; selectors: string[] }> = [
  { name: "Google Workspace", pattern: /(?:aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$/i, selectors: ["google"] },
  { name: "Microsoft 365", pattern: /\.mail\.protection\.outlook\.com$/i, selectors: ["selector1", "selector2"] },
  { name: "Proton Mail", pattern: /\.protonmail\.ch$/i, selectors: ["protonmail", "protonmail2", "protonmail3"] },
  { name: "Fastmail", pattern: /\.messagingengine\.com$/i, selectors: ["fm1", "fm2", "fm3"] },
  { name: "Zoho Mail", pattern: /\.zoho(?:mail)?\.(?:com|eu|in|com\.au)$/i, selectors: ["zmail", "zoho"] },
  { name: "Mimecast", pattern: /\.mimecast\.com$/i, selectors: ["mimecast"] },
  { name: "Proofpoint", pattern: /\.pphosted\.com$/i, selectors: ["pphosted", "proofpoint"] },
  { name: "Cloudflare Email Routing", pattern: /\.mx\.cloudflare\.net$/i, selectors: [] },
  { name: "Amazon SES", pattern: /\.amazonaws\.com$/i, selectors: [] },
  { name: "Mailgun", pattern: /\.mailgun\.org$/i, selectors: ["krs", "mg", "mailo"] },
  { name: "Postmark", pattern: /\.postmarkapp\.com$/i, selectors: ["pm"] },
  { name: "Improvmx", pattern: /\.improvmx\.com$/i, selectors: [] },
  { name: "Rackspace", pattern: /\.emailsrvr\.com$/i, selectors: [] },
  { name: "iCloud Custom Domain", pattern: /\.mail\.icloud\.com$/i, selectors: ["sig1"] },
];

export function detectProviderSelectors(providers: string[]): string[] {
  const out = new Set<string>();
  for (const provider of providers) {
    const match = PROVIDER_PATTERNS.find((p) => p.name === provider);
    if (match) {
      for (const s of match.selectors) {
        out.add(s);
      }
    }
  }
  return Array.from(out);
}

export async function auditMx(
  domain: string,
  resolver: DnsResolver,
  issues: AuditIssue[]
): Promise<MxAuditResult> {
  const maxScore = 10;
  const res = await resolver.query(domain, "MX");

  const records: MxRecord[] = [];
  for (const ans of res.answers) {
    const parts = ans.data.trim().split(/\s+/);
    if (parts.length >= 2) {
      const priority = Number.parseInt(parts[0]!, 10);
      const exchange = parts[1]!.replace(/\.$/, "").toLowerCase();
      if (!Number.isNaN(priority)) {
        records.push({ priority, exchange });
      }
    }
  }

  records.sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));

  const nullMx = records.length === 1 && records[0]!.priority === 0 && records[0]!.exchange === "";
  const providers = new Set<string>();
  for (const rec of records) {
    for (const p of PROVIDER_PATTERNS) {
      if (p.pattern.test(rec.exchange)) {
        providers.add(p.name);
      }
    }
  }

  let score = 0;
  if (nullMx) {
    score = maxScore;
    issues.push({
      code: "MX_NULL_RECORD",
      severity: "info",
      category: "mx",
      title: "Null MX record detected (RFC 7505)",
      detail: "This domain explicitly declares that it does not accept incoming email (`0 .`).",
      remediation: "No action needed if this is a parked or non-email domain.",
    });
  } else if (records.length === 0) {
    score = 0;
    issues.push({
      code: "MX_MISSING",
      severity: "high",
      category: "mx",
      title: "No MX records found",
      detail: `No MX records exist for ${domain}. Sending servers cannot reliably deliver mail or bounce notifications.`,
      remediation: "Add MX records for your email provider, or add a Null MX record (`0 .`) if this domain should never receive mail.",
    });
  } else {
    score = records.length >= 2 ? maxScore : 8;
    if (records.length === 1 && !providers.has("Microsoft 365") && !providers.has("Google Workspace")) {
      issues.push({
        code: "MX_SINGLE_HOST",
        severity: "low",
        category: "mx",
        title: "Single MX record without backup host",
        detail: `Only one MX host (${records[0]!.exchange}) is configured.`,
        remediation: "Add a secondary MX host if your provider supports redundant mail exchangers.",
      });
    }
  }

  return {
    found: records.length > 0,
    null_mx: nullMx,
    records,
    detected_providers: Array.from(providers),
    score,
    max_score: maxScore,
  };
}
