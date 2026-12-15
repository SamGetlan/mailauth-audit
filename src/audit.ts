import { auditBimi } from "./bimi.js";
import { auditDkim } from "./dkim.js";
import { auditDmarc } from "./dmarc.js";
import { DohDnsResolver, normalizeDomain } from "./dns.js";
import { auditMtaSts, auditTlsRpt } from "./mta-sts.js";
import { auditMx } from "./mx.js";
import { auditSpf } from "./spf.js";
import type {
  AuditIssue,
  DnsResolver,
  DnsSecurityResult,
  DomainAuditReport,
  RecommendedDnsRecord,
} from "./types.js";

function computeGrade(score: number): DomainAuditReport["grade"] {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 82) return "A-";
  if (score >= 76) return "B+";
  if (score >= 70) return "B";
  if (score >= 58) return "C";
  if (score >= 42) return "D";
  return "F";
}

function computeRisk(
  score: number,
  issues: AuditIssue[]
): DomainAuditReport["deliverability_risk"] {
  const hasCritical = issues.some((i) => i.severity === "critical");
  if (hasCritical || score < 50) return "critical";
  const highCount = issues.filter((i) => i.severity === "high").length;
  if (highCount >= 2 || score < 70) return "high";
  if (highCount === 1 || score < 85) return "moderate";
  return "low";
}

async function auditDnsSecurity(
  domain: string,
  resolver: DnsResolver
): Promise<DnsSecurityResult> {
  const maxScore = 3;
  const [dsRes, caaRes] = await Promise.all([
    resolver.query(domain, "DS"),
    resolver.query(domain, "CAA"),
  ]);

  const dnssecSigned = dsRes.answers.length > 0 || dsRes.ad;
  const caaRecords = caaRes.answers.map((a) => a.data);
  const caaFound = caaRecords.length > 0;

  let score = 0;
  if (dnssecSigned) score += 2;
  if (caaFound) score += 1;

  return {
    dnssec_signed: dnssecSigned,
    caa_found: caaFound,
    caa_records: caaRecords,
    score,
    max_score: maxScore,
  };
}

export interface AuditOptions {
  selectors?: string[];
  resolver?: DnsResolver;
  fetchFn?: typeof fetch;
}

export async function auditDomain(
  rawDomain: string,
  options: AuditOptions = {}
): Promise<DomainAuditReport> {
  const started = Date.now();
  const domain = normalizeDomain(rawDomain);
  const resolver = options.resolver ?? new DohDnsResolver();
  const issues: AuditIssue[] = [];
  const recommendations: RecommendedDnsRecord[] = [];

  // Phase 1: MX first so we know detected email providers for SPF recommendations & DKIM selector priority
  const mx = await auditMx(domain, resolver, issues);

  // Phase 2: Parallel core email auth & security audits
  const [spf, dmarc, dkim, mtaSts, tlsRpt, dnsSecurity] = await Promise.all([
    auditSpf(domain, resolver, mx.detected_providers, issues, recommendations),
    auditDmarc(domain, resolver, issues, recommendations),
    auditDkim(domain, resolver, mx.detected_providers, options.selectors, issues),
    auditMtaSts(domain, resolver, mx.records, issues, options.fetchFn),
    auditTlsRpt(domain, resolver, issues, recommendations),
    auditDnsSecurity(domain, resolver),
  ]);

  // Phase 3: BIMI depends on DMARC eligibility
  const bimi = await auditBimi(domain, resolver, dmarc, issues);

  const totalScore = Math.min(
    100,
    mx.score +
      spf.score +
      dmarc.score +
      dkim.score +
      mtaSts.score +
      tlsRpt.score +
      bimi.score +
      dnsSecurity.score
  );

  // Sort issues by severity
  const severityOrder: Record<AuditIssue["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };
  issues.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const grade = computeGrade(totalScore);
  const risk = computeRisk(totalScore, issues);
  const criticalCount = issues.filter((i) => i.severity === "critical").length;
  const highCount = issues.filter((i) => i.severity === "high").length;

  let summary = `${domain} scored ${totalScore}/100 (${grade}) with ${risk} deliverability risk.`;
  if (criticalCount > 0) {
    summary += ` Found ${criticalCount} critical issue(s) that can cause spoofing exposure or inbox rejection.`;
  } else if (highCount > 0) {
    summary += ` Found ${highCount} high-priority authentication gap(s) worth fixing.`;
  } else {
    summary += ` Core email authentication is healthy.`;
  }

  return {
    domain,
    audited_at: new Date().toISOString(),
    duration_ms: Date.now() - started,
    score: totalScore,
    grade,
    deliverability_risk: risk,
    summary,
    checks: {
      mx,
      spf,
      dmarc,
      dkim,
      mta_sts: mtaSts,
      tls_rpt: tlsRpt,
      bimi,
      dns_security: dnsSecurity,
    },
    issues,
    recommended_dns_records: recommendations,
  };
}
