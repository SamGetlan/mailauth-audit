import type { AuditIssue, BimiAuditResult, DmarcAuditResult, DnsResolver } from "./types.js";

export async function auditBimi(
  domain: string,
  resolver: DnsResolver,
  dmarc: DmarcAuditResult,
  issues: AuditIssue[]
): Promise<BimiAuditResult> {
  const maxScore = 4;
  const host = `default._bimi.${domain}`;
  const txtRes = await resolver.query(host, "TXT");

  const record = txtRes.answers
    .map((a) => a.data.trim())
    .find((t) => /^v=BIMI1(?:\s*;|$)/i.test(t));

  const dmarcEligible =
    dmarc.found &&
    (dmarc.policy === "reject" || dmarc.policy === "quarantine") &&
    dmarc.percentage === 100;

  if (!record) {
    return {
      found: false,
      record: null,
      logo_url: null,
      authority_url: null,
      dmarc_eligible: dmarcEligible,
      score: 0,
      max_score: maxScore,
    };
  }

  const logoMatch = record.match(/(?:^|;\s*)l=([^;]*)/i);
  const authMatch = record.match(/(?:^|;\s*)a=([^;]*)/i);
  const logoUrl = logoMatch?.[1]?.trim() || null;
  const authorityUrl = authMatch?.[1]?.trim() || null;

  let score = 0;
  if (logoUrl && /^https:\/\//i.test(logoUrl)) {
    score += 2;
  }
  if (authorityUrl && /^https:\/\//i.test(authorityUrl)) {
    score += 2;
  }

  if (!dmarcEligible) {
    score = Math.min(score, 1);
    issues.push({
      code: "BIMI_INELIGIBLE_DMARC",
      severity: "low",
      category: "bimi",
      title: "BIMI record published, but DMARC is not at full enforcement",
      detail: "Mailbox providers only display BIMI logos when DMARC is set to p=quarantine or p=reject with pct=100.",
      remediation: "Enforce DMARC (p=quarantine or p=reject, pct=100) so your BIMI brand logo renders in inboxes.",
    });
  }

  return {
    found: true,
    record,
    logo_url: logoUrl,
    authority_url: authorityUrl,
    dmarc_eligible: dmarcEligible,
    score,
    max_score: maxScore,
  };
}
