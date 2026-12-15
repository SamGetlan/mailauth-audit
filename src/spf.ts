import type {
  AuditIssue,
  DnsResolver,
  RecommendedDnsRecord,
  SpfAuditResult,
  SpfIncludeNode,
} from "./types.js";

const MAX_SPF_LOOKUPS = 10;
const MAX_VOID_LOOKUPS = 2;
const MAX_RECURSION_DEPTH = 10;

interface SpfWalkState {
  lookups: number;
  voidLookups: number;
  hasPtr: boolean;
  visited: Set<string>;
}

function extractSpfRecords(txts: string[]): string[] {
  return txts
    .map((t) => t.trim())
    .filter((t) => /^v=spf1(?:\s|$)/i.test(t));
}

function parseAllQualifier(tokens: string[]): "-" | "~" | "?" | "+" | null {
  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === "all" || lower === "+all") return "+";
    if (lower === "-all") return "-";
    if (lower === "~all") return "~";
    if (lower === "?all") return "?";
  }
  return null;
}

async function resolveSpfDomain(
  domain: string,
  resolver: DnsResolver,
  state: SpfWalkState,
  depth: number,
  issues: AuditIssue[]
): Promise<{ record: string | null; children: SpfIncludeNode[]; addedLookups: number; error?: string }> {
  if (depth > MAX_RECURSION_DEPTH) {
    return { record: null, children: [], addedLookups: 0, error: "Max recursion depth exceeded" };
  }
  if (state.visited.has(domain.toLowerCase())) {
    issues.push({
      code: "SPF_LOOP_DETECTED",
      severity: "critical",
      category: "spf",
      title: "Circular SPF include/redirect loop detected",
      detail: `SPF evaluation encountered a recursive loop referencing ${domain}.`,
      remediation: `Remove the circular include/redirect referencing ${domain}.`,
    });
    return { record: null, children: [], addedLookups: 0, error: "Circular include loop" };
  }
  state.visited.add(domain.toLowerCase());

  const startLookups = state.lookups;
  const txtRes = await resolver.query(domain, "TXT");
  const spfRecords = extractSpfRecords(txtRes.answers.map((a) => a.data));

  if (spfRecords.length === 0) {
    if (depth > 0) {
      state.voidLookups += 1;
    }
    return { record: null, children: [], addedLookups: 0, error: "No SPF record found" };
  }

  const record = spfRecords[0]!;
  const tokens = record.split(/\s+/).slice(1);
  const children: SpfIncludeNode[] = [];

  for (const rawToken of tokens) {
    const token = rawToken.trim();
    if (!token) continue;
    const stripped = token.replace(/^[+\-~?]/, "");
    const lower = stripped.toLowerCase();

    if (lower.startsWith("include:")) {
      const target = stripped.slice("include:".length).trim().toLowerCase();
      if (!target || target.includes("%{")) {
        state.lookups += 1;
        continue;
      }
      state.lookups += 1;
      const before = state.lookups;
      const sub = await resolveSpfDomain(target, resolver, state, depth + 1, issues);
      children.push({
        domain: target,
        mechanism: "include",
        record: sub.record,
        lookups_added: 1 + (state.lookups - before),
        children: sub.children,
        error: sub.error,
      });
    } else if (lower.startsWith("redirect=")) {
      const target = stripped.slice("redirect=".length).trim().toLowerCase();
      if (!target || target.includes("%{")) {
        state.lookups += 1;
        continue;
      }
      state.lookups += 1;
      const before = state.lookups;
      const sub = await resolveSpfDomain(target, resolver, state, depth + 1, issues);
      children.push({
        domain: target,
        mechanism: "redirect",
        record: sub.record,
        lookups_added: 1 + (state.lookups - before),
        children: sub.children,
        error: sub.error,
      });
    } else if (lower === "a" || lower.startsWith("a:") || lower.startsWith("a/")) {
      state.lookups += 1;
      const targetHost = lower.startsWith("a:")
        ? stripped.slice(2).split("/")[0]!
        : domain;
      if (targetHost && !targetHost.includes("%{")) {
        const aRes = await resolver.query(targetHost, "A");
        if (aRes.answers.length === 0) {
          const aaaaRes = await resolver.query(targetHost, "AAAA");
          if (aaaaRes.answers.length === 0) {
            state.voidLookups += 1;
          }
        }
      }
    } else if (lower === "mx" || lower.startsWith("mx:") || lower.startsWith("mx/")) {
      state.lookups += 1;
      const targetHost = lower.startsWith("mx:")
        ? stripped.slice(3).split("/")[0]!
        : domain;
      if (targetHost && !targetHost.includes("%{")) {
        const mxRes = await resolver.query(targetHost, "MX");
        if (mxRes.answers.length === 0) {
          state.voidLookups += 1;
        }
      }
    } else if (lower === "ptr" || lower.startsWith("ptr:")) {
      state.lookups += 1;
      state.hasPtr = true;
    } else if (lower.startsWith("exists:")) {
      state.lookups += 1;
    }
  }

  return {
    record,
    children,
    addedLookups: state.lookups - startLookups,
  };
}

export async function auditSpf(
  domain: string,
  resolver: DnsResolver,
  detectedProviders: string[],
  issues: AuditIssue[],
  recommendations: RecommendedDnsRecord[]
): Promise<SpfAuditResult> {
  const maxScore = 25;
  const txtRes = await resolver.query(domain, "TXT");
  const spfRecords = extractSpfRecords(txtRes.answers.map((a) => a.data));

  if (spfRecords.length === 0) {
    const suggestedIncludes: string[] = [];
    if (detectedProviders.includes("Google Workspace")) suggestedIncludes.push("include:_spf.google.com");
    if (detectedProviders.includes("Microsoft 365")) suggestedIncludes.push("include:spf.protection.outlook.com");
    if (detectedProviders.includes("Proton Mail")) suggestedIncludes.push("include:_spf.protonmail.ch");
    if (detectedProviders.includes("Fastmail")) suggestedIncludes.push("include:spf.messagingengine.com");
    if (detectedProviders.includes("Zoho Mail")) suggestedIncludes.push("include:zoho.com");

    const suggestedValue =
      suggestedIncludes.length > 0
        ? `v=spf1 ${suggestedIncludes.join(" ")} ~all`
        : "v=spf1 -all";

    issues.push({
      code: "SPF_MISSING",
      severity: "critical",
      category: "spf",
      title: "Missing SPF record",
      detail: `No v=spf1 TXT record was found for ${domain}. Receiving mail servers cannot verify authorized sending IPs.`,
      remediation: `Publish a TXT record at ${domain} authorizing your mail senders (e.g., "${suggestedValue}").`,
    });

    recommendations.push({
      type: "TXT",
      host: domain,
      value: suggestedValue,
      reason: "Authorize legitimate sending servers and prevent unauthorized IP spoofing (SPF).",
    });

    return {
      found: false,
      record: null,
      record_count: 0,
      valid_syntax: false,
      dns_lookups: 0,
      max_dns_lookups: MAX_SPF_LOOKUPS,
      void_lookups: 0,
      all_qualifier: null,
      mechanisms: [],
      include_tree: [],
      has_deprecated_ptr: false,
      score: 0,
      max_score: maxScore,
    };
  }

  let validSyntax = true;
  if (spfRecords.length > 1) {
    validSyntax = false;
    issues.push({
      code: "SPF_MULTIPLE_RECORDS",
      severity: "critical",
      category: "spf",
      title: "Multiple SPF records found (RFC 7208 PermError)",
      detail: `Found ${spfRecords.length} v=spf1 TXT records on ${domain}. RFC 7208 mandates at most one SPF record; receivers treat multiples as a permanent failure.`,
      remediation: "Merge all mechanisms into a single v=spf1 TXT record and delete the duplicates.",
    });
  }

  const primary = spfRecords[0]!;
  const mechanisms = primary.split(/\s+/).slice(1).filter(Boolean);
  const allQualifier = parseAllQualifier(mechanisms);
  const hasRedirect = mechanisms.some((m) => m.toLowerCase().startsWith("redirect="));

  const state: SpfWalkState = {
    lookups: 0,
    voidLookups: 0,
    hasPtr: false,
    visited: new Set<string>(),
  };

  const walked = await resolveSpfDomain(domain, resolver, state, 0, issues);

  // Check if all qualifier lives in redirect target
  let effectiveAllQualifier = allQualifier;
  if (!effectiveAllQualifier && hasRedirect && walked.children.length > 0) {
    const redirectChild = walked.children.find((c) => c.mechanism === "redirect" && c.record);
    if (redirectChild?.record) {
      effectiveAllQualifier = parseAllQualifier(redirectChild.record.split(/\s+/).slice(1));
    }
  }

  let score = maxScore;

  if (spfRecords.length > 1) {
    score -= 15;
  }

  if (state.lookups > MAX_SPF_LOOKUPS) {
    validSyntax = false;
    score -= 15;
    issues.push({
      code: "SPF_TOO_MANY_LOOKUPS",
      severity: "critical",
      category: "spf",
      title: `SPF exceeds RFC 7208 10-DNS-lookup limit (${state.lookups}/10)`,
      detail: `Recursive SPF resolution requires ${state.lookups} DNS lookups. Mail servers return PermError above 10 lookups, causing legitimate emails to fail SPF.`,
      remediation: "Remove unused third-party includes, replace static includes with ip4/ip6 ranges, or move marketing senders to a dedicated subdomain.",
    });
  } else if (state.lookups >= 8) {
    score -= 3;
    issues.push({
      code: "SPF_NEAR_LOOKUP_LIMIT",
      severity: "medium",
      category: "spf",
      title: `SPF is close to the 10-lookup limit (${state.lookups}/10)`,
      detail: `Current SPF uses ${state.lookups} of 10 allowed DNS lookups. A single upstream vendor change could push you into PermError.`,
      remediation: "Audit included SaaS vendors and remove any retired sending services.",
    });
  }

  if (state.voidLookups > MAX_VOID_LOOKUPS) {
    score -= 5;
    issues.push({
      code: "SPF_EXCESSIVE_VOID_LOOKUPS",
      severity: "high",
      category: "spf",
      title: `Too many SPF void lookups (${state.voidLookups}, limit 2)`,
      detail: "Multiple SPF mechanisms resolve to empty/NXDOMAIN responses, which violates RFC 7208 section 4.6.4.",
      remediation: "Remove broken or unused include/a/mx mechanisms that no longer resolve.",
    });
  }

  if (effectiveAllQualifier === "+") {
    score -= 20;
    issues.push({
      code: "SPF_PASS_ALL",
      severity: "critical",
      category: "spf",
      title: "SPF ends with +all (allows anyone on the internet to spoof your domain)",
      detail: "The +all mechanism explicitly authorizes every IP address worldwide to send mail as your domain.",
      remediation: "Change +all to ~all (softfail) or -all (hardfail) immediately.",
    });
  } else if (effectiveAllQualifier === "?") {
    score -= 10;
    issues.push({
      code: "SPF_NEUTRAL_ALL",
      severity: "high",
      category: "spf",
      title: "SPF uses neutral ?all policy",
      detail: "Using ?all provides no protection against spoofing.",
      remediation: "Tighten ?all to ~all (recommended with DMARC) or -all.",
    });
  } else if (!effectiveAllQualifier && !hasRedirect) {
    score -= 8;
    issues.push({
      code: "SPF_MISSING_ALL",
      severity: "medium",
      category: "spf",
      title: "SPF record lacks an explicit all mechanism",
      detail: "Without a terminating ~all or -all, SPF defaults to neutral (?all) for unmatched senders.",
      remediation: "Append ~all or -all to the end of your SPF record.",
    });
  }

  if (state.hasPtr) {
    score -= 3;
    issues.push({
      code: "SPF_DEPRECATED_PTR",
      severity: "medium",
      category: "spf",
      title: "SPF uses deprecated ptr mechanism",
      detail: "RFC 7208 deprecates `ptr` because it is slow, unreliable, and adds unnecessary DNS load.",
      remediation: "Replace `ptr` with explicit `ip4`/`ip6` ranges or `include:` directives.",
    });
  }

  // Flag overly broad CIDR blocks
  for (const mech of mechanisms) {
    const ip4Match = mech.match(/^ip4:[^/]+\/(\d+)$/i);
    if (ip4Match) {
      const prefix = Number.parseInt(ip4Match[1]!, 10);
      if (prefix < 16) {
        score -= 5;
        issues.push({
          code: "SPF_OVERBROAD_IP4",
          severity: "high",
          category: "spf",
          title: `Overly broad IPv4 range in SPF (${mech})`,
          detail: `Authorizing a /${prefix} IPv4 range permits millions of unrelated hosts to send mail as your domain.`,
          remediation: "Restrict ip4 entries to the narrowest CIDR block owned by your mail servers.",
        });
      }
    }
  }

  return {
    found: true,
    record: primary,
    record_count: spfRecords.length,
    valid_syntax: validSyntax,
    dns_lookups: state.lookups,
    max_dns_lookups: MAX_SPF_LOOKUPS,
    void_lookups: state.voidLookups,
    all_qualifier: effectiveAllQualifier,
    mechanisms,
    include_tree: walked.children,
    has_deprecated_ptr: state.hasPtr,
    score: Math.max(0, score),
    max_score: maxScore,
  };
}
