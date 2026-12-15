import { describe, expect, it } from "vitest";
import { auditDomain } from "../src/audit.js";
import { estimateDkimKeyBits } from "../src/dkim.js";
import { normalizeDomain, parseTxtData } from "../src/dns.js";
import app from "../src/index.js";
import type { DnsQueryResult, DnsRecordType, DnsResolver } from "../src/types.js";

class MockDnsResolver implements DnsResolver {
  private records: Record<string, string[]>;

  constructor(records: Record<string, string[]>) {
    this.records = records;
  }

  async query(name: string, type: DnsRecordType): Promise<DnsQueryResult> {
    const key = `${name.toLowerCase()}::${type}`;
    const list = this.records[key] ?? [];
    return {
      status: list.length > 0 ? 0 : 3,
      ad: Boolean(this.records[`${name.toLowerCase()}::AD`]),
      answers: list.map((data) => ({
        name: name.toLowerCase(),
        type: 16,
        TTL: 300,
        data,
      })),
    };
  }
}

describe("Domain normalization & TXT unquoting", () => {
  it("normalizes domains, URLs, and email addresses", () => {
    expect(normalizeDomain("  HTTPS://Stripe.com/pricing ")).toBe("stripe.com");
    expect(normalizeDomain("alice@Example.COM.")).toBe("example.com");
    expect(() => normalizeDomain("127.0.0.1")).toThrow();
    expect(() => normalizeDomain("myhost.localhost")).toThrow();
  });

  it("concatenates multi-chunk DoH TXT strings", () => {
    expect(parseTxtData('"v=spf1 include:_spf.google.com " "~all"')).toBe(
      "v=spf1 include:_spf.google.com ~all"
    );
  });
});

function makeBase64Bytes(len: number): string {
  return btoa("A".repeat(len));
}

describe("DKIM key size estimator", () => {
  it("distinguishes 1024-bit RSA, 2048-bit RSA, and Ed25519", () => {
    const fake1024 = makeBase64Bytes(162);
    const fake2048 = makeBase64Bytes(294);
    const fakeEd25519 = makeBase64Bytes(32);

    expect(estimateDkimKeyBits(fake1024, "rsa")).toBe(1024);
    expect(estimateDkimKeyBits(fake2048, "rsa")).toBe(2048);
    expect(estimateDkimKeyBits(fakeEd25519, "ed25519")).toBe(256);
  });
});

describe("Full MailAuth Audit Engine (Deterministic Mock DNS)", () => {
  it("awards A+ to a fully hardened domain", async () => {
    const rsa2048 = makeBase64Bytes(294);
    const resolver = new MockDnsResolver({
      "secure.example::MX": ["10 aspmx.l.google.com.", "20 alt1.aspmx.l.google.com."],
      "secure.example::TXT": ["v=spf1 include:_spf.google.com -all"],
      "_spf.google.com::TXT": ["v=spf1 ip4:35.190.247.0/24 -all"],
      "_dmarc.secure.example::TXT": [
        "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@secure.example; pct=100",
      ],
      "google._domainkey.secure.example::TXT": [`v=DKIM1; k=rsa; p=${rsa2048}`],
      "_mta-sts.secure.example::TXT": ["v=STSv1; id=20260101"],
      "_smtp._tls.secure.example::TXT": ["v=TLSRPTv1; rua=mailto:tls@secure.example"],
      "default._bimi.secure.example::TXT": [
        "v=BIMI1; l=https://secure.example/logo.svg; a=https://secure.example/vmc.pem",
      ],
      "secure.example::DS": ["12345 13 2 ABCDEF"],
      "secure.example::CAA": ['0 issue "letsencrypt.org"'],
    });

    const mockFetch: typeof fetch = async () =>
      new Response(
        "version: STSv1\nmode: enforce\nmx: aspmx.l.google.com\nmx: *.aspmx.l.google.com\nmax_age: 604800\n",
        { status: 200 }
      );

    const report = await auditDomain("secure.example", { resolver, fetchFn: mockFetch });
    expect(report.score).toBe(100);
    expect(report.grade).toBe("A+");
    expect(report.deliverability_risk).toBe("low");
    expect(report.checks.mx.detected_providers).toContain("Google Workspace");
    expect(report.checks.spf.dns_lookups).toBe(1);
    expect(report.checks.dkim.strongest_key_bits).toBe(2048);
    expect(report.checks.mta_sts.mx_aligned).toBe(true);
    expect(report.checks.bimi.dmarc_eligible).toBe(true);
  });

  it("flags SPF >10 lookups PermError, +all, missing DMARC, and generates copy-paste DNS fixes", async () => {
    const records: Record<string, string[]> = {
      "broken.example::MX": ["10 aspmx.l.google.com."],
      "broken.example::TXT": [
        "v=spf1 include:i1.test include:i2.test include:i3.test include:i4.test include:i5.test include:i6.test include:i7.test include:i8.test include:i9.test include:i10.test include:i11.test +all",
      ],
    };
    for (let i = 1; i <= 11; i++) {
      records[`i${i}.test::TXT`] = ["v=spf1 ip4:192.0.2.1 -all"];
    }

    const report = await auditDomain("broken.example", {
      resolver: new MockDnsResolver(records),
      fetchFn: async () => new Response("", { status: 404 }),
    });

    const codes = report.issues.map((i) => i.code);
    expect(codes).toContain("SPF_TOO_MANY_LOOKUPS");
    expect(codes).toContain("SPF_PASS_ALL");
    expect(codes).toContain("DMARC_MISSING");
    expect(report.checks.spf.dns_lookups).toBe(11);
    expect(report.deliverability_risk).toBe("critical");
    expect(report.recommended_dns_records.some((r) => r.host === "_dmarc.broken.example")).toBe(true);
  });

  it("protects against circular SPF include loops", async () => {
    const resolver = new MockDnsResolver({
      "loop.example::MX": ["10 mail.loop.example."],
      "loop.example::TXT": ["v=spf1 include:b.loop.example ~all"],
      "b.loop.example::TXT": ["v=spf1 include:loop.example ~all"],
    });

    const report = await auditDomain("loop.example", {
      resolver,
      fetchFn: async () => new Response("", { status: 404 }),
    });

    expect(report.issues.some((i) => i.code === "SPF_LOOP_DETECTED")).toBe(true);
  });
});

describe("HTTP Router, RapidAPI Auth Guard & MCP Endpoint", () => {
  it("enforces RAPIDAPI_PROXY_SECRET on /v1/* when configured", async () => {
    const denied = await app.request(
      "/v1/audit?domain=example.com",
      {},
      { RAPIDAPI_PROXY_SECRET: "super-secret" }
    );
    expect(denied.status).toBe(401);

    const allowed = await app.request(
      "/health",
      {},
      { RAPIDAPI_PROXY_SECRET: "super-secret" }
    );
    expect(allowed.status).toBe(200);
  });

  it("serves OpenAPI spec and landing HTML", async () => {
    const specRes = await app.request("/openapi.json");
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(spec.openapi).toBe("3.0.3");
    expect(spec.paths["/v1/audit"]).toBeDefined();
    expect(spec.paths["/v1/audit/bulk"]).toBeDefined();

    const htmlRes = await app.request("/");
    expect(htmlRes.status).toBe(200);
    const html = await htmlRes.text();
    expect(html).toContain("MailAuth Audit");
  });

  it("responds to MCP tools/list", async () => {
    const res = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(res.status).toBe(200);
    const payload = (await res.json()) as { result: { tools: Array<{ name: string }> } };
    expect(payload.result.tools.map((t) => t.name)).toContain("audit_email_domain");
  });

  it("live DNS integration check against stripe.com", async () => {
    const report = await auditDomain("stripe.com");
    expect(report.domain).toBe("stripe.com");
    expect(report.checks.spf.found).toBe(true);
    expect(report.checks.dmarc.found).toBe(true);
    expect(report.score).toBeGreaterThanOrEqual(70);
  });
});
