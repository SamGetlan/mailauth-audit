import type {
  AuditIssue,
  DnsResolver,
  MtaStsAuditResult,
  MxRecord,
  RecommendedDnsRecord,
  TlsRptAuditResult,
} from "./types.js";

function matchesMxPattern(host: string, pattern: string): boolean {
  const h = host.toLowerCase();
  const p = pattern.toLowerCase();
  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length && !h.slice(0, -suffix.length).includes(".");
  }
  return h === p;
}

export async function auditMtaSts(
  domain: string,
  resolver: DnsResolver,
  mxRecords: MxRecord[],
  issues: AuditIssue[],
  fetchFn: typeof fetch = fetch
): Promise<MtaStsAuditResult> {
  const maxScore = 8;
  const dnsHost = `_mta-sts.${domain}`;
  const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;

  const txtRes = await resolver.query(dnsHost, "TXT");
  const stsRecord = txtRes.answers
    .map((a) => a.data.trim())
    .find((t) => /^v=STSv1(?:\s*;|$)/i.test(t));

  if (!stsRecord) {
    issues.push({
      code: "MTA_STS_MISSING",
      severity: "low",
      category: "mta_sts",
      title: "MTA-STS is not configured",
      detail: `No _mta-sts.${domain} TXT record found. Without MTA-STS, inbound SMTP traffic is vulnerable to TLS downgrade (MITM) attacks.`,
      remediation: `Publish _mta-sts.${domain} TXT ("v=STSv1; id=YYYYMMDD01") and host https://mta-sts.${domain}/.well-known/mta-sts.txt.`,
    });
    return {
      dns_found: false,
      dns_record: null,
      policy_id: null,
      policy_fetched: false,
      policy_url: policyUrl,
      mode: null,
      max_age: null,
      mx_patterns: [],
      mx_aligned: null,
      score: 0,
      max_score: maxScore,
    };
  }

  const idMatch = stsRecord.match(/(?:^|;\s*)id=([a-zA-Z0-9]+)/i);
  const policyId = idMatch?.[1] ?? null;

  let policyText: string | null = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const res = await fetchFn(policyUrl, {
      redirect: "error", // RFC 8461 prohibits HTTP redirects for MTA-STS policy files
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      policyText = await res.text();
    }
  } catch {
    policyText = null;
  }

  if (!policyText) {
    issues.push({
      code: "MTA_STS_POLICY_UNREACHABLE",
      severity: "medium",
      category: "mta_sts",
      title: "MTA-STS DNS record exists, but HTTPS policy file could not be fetched",
      detail: `Found ${dnsHost}, but fetching ${policyUrl} failed or redirected (RFC 8461 forbids redirects).`,
      remediation: `Ensure ${policyUrl} serves text/plain over valid HTTPS with HTTP 200 and no redirects.`,
    });
    return {
      dns_found: true,
      dns_record: stsRecord,
      policy_id: policyId,
      policy_fetched: false,
      policy_url: policyUrl,
      mode: null,
      max_age: null,
      mx_patterns: [],
      mx_aligned: null,
      score: 2,
      max_score: maxScore,
    };
  }

  let mode: "enforce" | "testing" | "none" | null = null;
  let maxAge: number | null = null;
  const mxPatterns: string[] = [];

  for (const rawLine of policyText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const colonIdx = line.indexOf(":");
    if (colonIdx === -1) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (key === "mode" && (val === "enforce" || val === "testing" || val === "none")) {
      mode = val;
    } else if (key === "max_age") {
      const parsed = Number.parseInt(val, 10);
      if (!Number.isNaN(parsed)) maxAge = parsed;
    } else if (key === "mx" && val) {
      mxPatterns.push(val);
    }
  }

  let mxAligned: boolean | null = null;
  if (mxRecords.length > 0 && mxPatterns.length > 0) {
    mxAligned = mxRecords.every((rec) =>
      mxPatterns.some((pattern) => matchesMxPattern(rec.exchange, pattern))
    );
  }

  let score = maxScore;
  if (mode === "none" || !mode) {
    score = 2;
  } else if (mode === "testing") {
    score = 5;
    issues.push({
      code: "MTA_STS_TESTING_MODE",
      severity: "info",
      category: "mta_sts",
      title: "MTA-STS policy is in testing mode",
      detail: "MTA-STS testing mode reports TLS issues via TLS-RPT without enforcing strict TLS delivery.",
      remediation: "Review TLS-RPT reports and switch `mode: enforce` when ready.",
    });
  }

  if (mxAligned === false) {
    score = Math.max(0, score - 4);
    issues.push({
      code: "MTA_STS_MX_MISMATCH",
      severity: "high",
      category: "mta_sts",
      title: "MTA-STS policy MX patterns do not match domain MX records",
      detail: `One or more active MX hosts are not covered by the MTA-STS policy's mx entries (${mxPatterns.join(", ")}). Under enforce mode this can cause delivery failures.`,
      remediation: "Update the `mx:` lines in your mta-sts.txt file to cover all active MX records and bump the DNS policy id.",
    });
  }

  return {
    dns_found: true,
    dns_record: stsRecord,
    policy_id: policyId,
    policy_fetched: true,
    policy_url: policyUrl,
    mode,
    max_age: maxAge,
    mx_patterns: mxPatterns,
    mx_aligned: mxAligned,
    score,
    max_score: maxScore,
  };
}

export async function auditTlsRpt(
  domain: string,
  resolver: DnsResolver,
  issues: AuditIssue[],
  recommendations: RecommendedDnsRecord[]
): Promise<TlsRptAuditResult> {
  const maxScore = 5;
  const host = `_smtp._tls.${domain}`;
  const txtRes = await resolver.query(host, "TXT");

  const record = txtRes.answers
    .map((a) => a.data.trim())
    .find((t) => /^v=TLSRPTv1(?:\s*;|$)/i.test(t));

  if (!record) {
    issues.push({
      code: "TLS_RPT_MISSING",
      severity: "low",
      category: "tls_rpt",
      title: "SMTP TLS Reporting (TLS-RPT) not configured",
      detail: `No TXT record found at ${host}. You will not receive diagnostic reports when inbound TLS handshakes fail.`,
      remediation: `Add a TXT record at ${host}: "v=TLSRPTv1; rua=mailto:tls-reports@${domain}".`,
    });
    recommendations.push({
      type: "TXT",
      host,
      value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`,
      reason: "Receive SMTP TLS failure reports (RFC 8460).",
    });
    return {
      found: false,
      record: null,
      rua: [],
      score: 0,
      max_score: maxScore,
    };
  }

  const ruaMatch = record.match(/(?:^|;\s*)rua=([^;]+)/i);
  const rua = ruaMatch?.[1]
    ? ruaMatch[1]
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  return {
    found: true,
    record,
    rua,
    score: rua.length > 0 ? maxScore : 2,
    max_score: maxScore,
  };
}
