export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface AuditIssue {
  code: string;
  severity: Severity;
  category: "mx" | "spf" | "dmarc" | "dkim" | "mta_sts" | "tls_rpt" | "bimi" | "dns";
  title: string;
  detail: string;
  remediation: string;
}

export interface RecommendedDnsRecord {
  type: "TXT" | "MX" | "CNAME";
  host: string;
  value: string;
  reason: string;
}

export interface DnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

export interface DnsQueryResult {
  status: number; // 0 = NOERROR, 3 = NXDOMAIN
  ad: boolean; // Authenticated Data (DNSSEC)
  answers: DnsAnswer[];
  error?: string;
}

export interface DnsResolver {
  query(name: string, type: DnsRecordType): Promise<DnsQueryResult>;
}

export type DnsRecordType = "TXT" | "MX" | "A" | "AAAA" | "CNAME" | "CAA" | "DS";

export interface MxRecord {
  priority: number;
  exchange: string;
}

export interface MxAuditResult {
  found: boolean;
  null_mx: boolean;
  records: MxRecord[];
  detected_providers: string[];
  score: number;
  max_score: number;
}

export interface SpfIncludeNode {
  domain: string;
  mechanism: "include" | "redirect";
  record: string | null;
  lookups_added: number;
  children: SpfIncludeNode[];
  error?: string;
}

export interface SpfAuditResult {
  found: boolean;
  record: string | null;
  record_count: number;
  valid_syntax: boolean;
  dns_lookups: number;
  max_dns_lookups: number;
  void_lookups: number;
  all_qualifier: "-" | "~" | "?" | "+" | null;
  mechanisms: string[];
  include_tree: SpfIncludeNode[];
  has_deprecated_ptr: boolean;
  score: number;
  max_score: number;
}

export interface DmarcAuditResult {
  found: boolean;
  record: string | null;
  record_count: number;
  valid_syntax: boolean;
  policy: "reject" | "quarantine" | "none" | null;
  subdomain_policy: "reject" | "quarantine" | "none" | null;
  percentage: number;
  adkim: "r" | "s";
  aspf: "r" | "s";
  rua: string[];
  ruf: string[];
  tags: Record<string, string>;
  score: number;
  max_score: number;
}

export interface DkimSelectorResult {
  selector: string;
  host: string;
  found: boolean;
  record: string | null;
  key_type: string | null;
  key_bits: number | null;
  revoked: boolean;
  testing_mode: boolean;
  valid: boolean;
}

export interface DkimAuditResult {
  selectors_checked: string[];
  found_selectors: DkimSelectorResult[];
  valid_key_found: boolean;
  strongest_key_bits: number | null;
  score: number;
  max_score: number;
}

export interface MtaStsAuditResult {
  dns_found: boolean;
  dns_record: string | null;
  policy_id: string | null;
  policy_fetched: boolean;
  policy_url: string;
  mode: "enforce" | "testing" | "none" | null;
  max_age: number | null;
  mx_patterns: string[];
  mx_aligned: boolean | null;
  score: number;
  max_score: number;
}

export interface TlsRptAuditResult {
  found: boolean;
  record: string | null;
  rua: string[];
  score: number;
  max_score: number;
}

export interface BimiAuditResult {
  found: boolean;
  record: string | null;
  logo_url: string | null;
  authority_url: string | null;
  dmarc_eligible: boolean;
  score: number;
  max_score: number;
}

export interface DnsSecurityResult {
  dnssec_signed: boolean;
  caa_found: boolean;
  caa_records: string[];
  score: number;
  max_score: number;
}

export interface DomainAuditReport {
  domain: string;
  audited_at: string;
  duration_ms: number;
  score: number;
  grade: "A+" | "A" | "A-" | "B+" | "B" | "C" | "D" | "F";
  deliverability_risk: "low" | "moderate" | "high" | "critical";
  summary: string;
  checks: {
    mx: MxAuditResult;
    spf: SpfAuditResult;
    dmarc: DmarcAuditResult;
    dkim: DkimAuditResult;
    mta_sts: MtaStsAuditResult;
    tls_rpt: TlsRptAuditResult;
    bimi: BimiAuditResult;
    dns_security: DnsSecurityResult;
  };
  issues: AuditIssue[];
  recommended_dns_records: RecommendedDnsRecord[];
}
