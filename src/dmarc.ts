import type {
  AuditIssue,
  DmarcAuditResult,
  DnsResolver,
  RecommendedDnsRecord,
} from "./types.js";

function parseTagValueList(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (key) {
      tags[key] = val;
    }
  }
  return tags;
}

function parsePolicy(val?: string): "reject" | "quarantine" | "none" | null {
  if (!val) return null;
  const lower = val.toLowerCase();
  if (lower === "reject" || lower === "quarantine" || lower === "none") {
    return lower;
  }
  return null;
}

function parseUriList(val?: string): string[] {
  if (!val) return [];
  return val
    .split(",")
    .map((u) => u.trim())
    .filter(Boolean);
}

export async function auditDmarc(
  domain: string,
  resolver: DnsResolver,
  issues: AuditIssue[],
  recommendations: RecommendedDnsRecord[]
): Promise<DmarcAuditResult> {
  const maxScore = 25;
  const host = `_dmarc.${domain}`;
  const txtRes = await resolver.query(host, "TXT");

  const dmarcRecords = txtRes.answers
    .map((a) => a.data.trim())
    .filter((t) => /^v=DMARC1(?:\s*;|$)/i.test(t));

  if (dmarcRecords.length === 0) {
    const suggested = `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; adkim=r; aspf=r; pct=100`;
    issues.push({
      code: "DMARC_MISSING",
      severity: "critical",
      category: "dmarc",
      title: "Missing DMARC record",
      detail: `No DMARC TXT record found at ${host}. Google and Yahoo enforce DMARC requirements for bulk senders, and attackers can freely spoof your domain.`,
      remediation: `Add a TXT record at ${host}. Start with p=none to monitor reports, then move to p=quarantine or p=reject.`,
    });
    recommendations.push({
      type: "TXT",
      host,
      value: suggested,
      reason: "Enable DMARC authentication enforcement and aggregate visibility reports.",
    });

    return {
      found: false,
      record: null,
      record_count: 0,
      valid_syntax: false,
      policy: null,
      subdomain_policy: null,
      percentage: 100,
      adkim: "r",
      aspf: "r",
      rua: [],
      ruf: [],
      tags: {},
      score: 0,
      max_score: maxScore,
    };
  }

  let validSyntax = true;
  let score = maxScore;

  if (dmarcRecords.length > 1) {
    validSyntax = false;
    score -= 15;
    issues.push({
      code: "DMARC_MULTIPLE_RECORDS",
      severity: "critical",
      category: "dmarc",
      title: "Multiple DMARC records found",
      detail: `Found ${dmarcRecords.length} DMARC records at ${host}. RFC 7489 requires receivers to ignore DMARC when multiple records exist.`,
      remediation: `Delete duplicate TXT records at ${host} so only one v=DMARC1 record remains.`,
    });
  }

  const record = dmarcRecords[0]!;
  const tags = parseTagValueList(record);
  const policy = parsePolicy(tags["p"]);
  const subdomainPolicy = parsePolicy(tags["sp"]);
  const adkim = tags["adkim"]?.toLowerCase() === "s" ? "s" : "r";
  const aspf = tags["aspf"]?.toLowerCase() === "s" ? "s" : "r";
  const rua = parseUriList(tags["rua"]);
  const ruf = parseUriList(tags["ruf"]);

  let percentage = 100;
  if (tags["pct"] !== undefined) {
    const parsedPct = Number.parseInt(tags["pct"], 10);
    if (Number.isNaN(parsedPct) || parsedPct < 0 || parsedPct > 100) {
      validSyntax = false;
      score -= 4;
      issues.push({
        code: "DMARC_INVALID_PCT",
        severity: "medium",
        category: "dmarc",
        title: `Invalid DMARC pct value (${tags["pct"]})`,
        detail: "The pct tag must be an integer between 0 and 100.",
        remediation: "Set pct=100 or remove the pct tag (defaults to 100).",
      });
    } else {
      percentage = parsedPct;
    }
  }

  if (!policy) {
    validSyntax = false;
    score -= 20;
    issues.push({
      code: "DMARC_MISSING_POLICY",
      severity: "critical",
      category: "dmarc",
      title: "DMARC record missing valid p= policy tag",
      detail: `The DMARC record at ${host} does not define a valid policy (none, quarantine, or reject).`,
      remediation: "Include p=quarantine or p=reject in your DMARC TXT record.",
    });
  } else if (policy === "none") {
    score -= 11;
    issues.push({
      code: "DMARC_POLICY_NONE",
      severity: "high",
      category: "dmarc",
      title: "DMARC is in monitoring-only mode (p=none)",
      detail: "p=none collects reports but does not block or quarantine spoofed emails impersonating your domain.",
      remediation: "After verifying legitimate senders pass SPF/DKIM in aggregate reports, upgrade to p=quarantine and eventually p=reject.",
    });
    recommendations.push({
      type: "TXT",
      host,
      value: record.replace(/p=none/i, "p=quarantine"),
      reason: "Upgrade DMARC from passive monitoring (p=none) to active spoofing protection (p=quarantine).",
    });
  } else if (policy === "quarantine") {
    score -= 3;
    issues.push({
      code: "DMARC_POLICY_QUARANTINE",
      severity: "info",
      category: "dmarc",
      title: "DMARC enforces quarantine (p=quarantine)",
      detail: "Unauthenticated emails are sent to spam/junk. Upgrading to p=reject provides maximum spoofing protection.",
      remediation: "Once confident all legitimate mail passes authentication, upgrade p=quarantine to p=reject.",
    });
  }

  if (policy && policy !== "none" && percentage < 100) {
    score -= 4;
    issues.push({
      code: "DMARC_PARTIAL_ENFORCEMENT",
      severity: "medium",
      category: "dmarc",
      title: `DMARC only enforces on ${percentage}% of messages (pct=${percentage})`,
      detail: `${100 - percentage}% of failing spoofed emails bypass your ${policy} policy.`,
      remediation: "Increase pct=100 once rollout testing is complete.",
    });
  }

  if (subdomainPolicy === "none" && policy !== "none") {
    score -= 4;
    issues.push({
      code: "DMARC_WEAK_SUBDOMAIN_POLICY",
      severity: "medium",
      category: "dmarc",
      title: "Subdomain policy is set to sp=none",
      detail: "Although your root domain is protected, attackers can still spoof arbitrary subdomains.",
      remediation: "Change sp=none to sp=quarantine or sp=reject.",
    });
  }

  if (rua.length === 0) {
    score -= 4;
    issues.push({
      code: "DMARC_NO_RUA",
      severity: "medium",
      category: "dmarc",
      title: "No DMARC aggregate reporting URI (rua) configured",
      detail: "Without a rua=mailto:... address, you receive zero visibility into who is sending mail as your domain or failing auth.",
      remediation: `Add rua=mailto:dmarc@${domain} (or your DMARC monitoring address) to your DMARC record.`,
    });
  } else {
    const invalidRua = rua.filter((u) => !/^mailto:[^@]+@[^@]+$/i.test(u));
    if (invalidRua.length > 0) {
      score -= 3;
      issues.push({
        code: "DMARC_MALFORMED_RUA",
        severity: "medium",
        category: "dmarc",
        title: "Malformed DMARC rua reporting URI",
        detail: `Invalid rua URI(s): ${invalidRua.join(", ")}. RFC 7489 requires mailto: prefixes.`,
        remediation: "Prefix every reporting address with mailto: (e.g., rua=mailto:dmarc@example.com).",
      });
    }
  }

  return {
    found: true,
    record,
    record_count: dmarcRecords.length,
    valid_syntax: validSyntax,
    policy,
    subdomain_policy: subdomainPolicy,
    percentage,
    adkim,
    aspf,
    rua,
    ruf,
    tags,
    score: Math.max(0, score),
    max_score: maxScore,
  };
}
