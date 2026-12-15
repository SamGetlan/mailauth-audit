import { Hono } from "hono";
import { cors } from "hono/cors";
import { auditDomain } from "./audit.js";
import { handleMcpRequest } from "./mcp.js";
import { buildOpenApiSpec } from "./openapi.js";
import { MAILAUTH_SEO_PAGES, renderLandingHtml, renderSitemapXml } from "./ui.js";

export interface Env {
  APP_NAME?: string;
  RAPIDAPI_URL?: string;
  PUBLIC_DEMO_ENABLED?: string;
  RAPIDAPI_PROXY_SECRET?: string;
  ADMIN_API_KEY?: string;
}

const app = new Hono<{ Bindings: Env }>();

// Lightweight in-memory demo rate limiter (per isolate) to protect public web checker
const demoBuckets = new Map<string, { count: number; resetAt: number }>();
const DEMO_LIMIT_PER_MIN = 8;

function checkDemoRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = demoBuckets.get(ip);
  if (!entry || now > entry.resetAt) {
    demoBuckets.set(ip, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (entry.count >= DEMO_LIMIT_PER_MIN) {
    return false;
  }
  entry.count += 1;
  return true;
}

app.use(
  "*",
  cors({
    origin: "*",
    allowMethods: ["GET", "POST", "OPTIONS"],
    allowHeaders: ["Content-Type", "X-RapidAPI-Key", "X-RapidAPI-Host", "X-RapidAPI-Proxy-Secret", "X-API-Key"],
  })
);

/**
 * Auth guard for paid /v1/* and /mcp endpoints.
 * When RAPIDAPI_PROXY_SECRET or ADMIN_API_KEY is configured in Cloudflare secrets,
 * callers must authenticate via RapidAPI's proxy secret or an explicit admin key.
 */
app.use("/v1/*", async (c, next) => {
  const proxySecret = c.env?.RAPIDAPI_PROXY_SECRET;
  const adminKey = c.env?.ADMIN_API_KEY;

  if (!proxySecret && !adminKey) {
    return next();
  }

  const incomingProxy = c.req.header("x-rapidapi-proxy-secret");
  const incomingAdmin = c.req.header("x-api-key") ?? c.req.header("authorization")?.replace(/^Bearer\s+/i, "");

  const proxyOk = Boolean(proxySecret && incomingProxy && incomingProxy === proxySecret);
  const adminOk = Boolean(adminKey && incomingAdmin && incomingAdmin === adminKey);

  if (!proxyOk && !adminOk) {
    return c.json(
      {
        error: "Unauthorized. Subscribe on RapidAPI or provide a valid X-API-Key header.",
        docs: c.env?.RAPIDAPI_URL ?? "https://rapidapi.com",
      },
      401
    );
  }

  return next();
});

for (const pagePath of Object.keys(MAILAUTH_SEO_PAGES)) {
  app.get(pagePath, (c) => {
    const origin = new URL(c.req.url).origin;
    const rapidUrl = c.env?.RAPIDAPI_URL ?? "https://rapidapi.com";
    return c.html(renderLandingHtml(rapidUrl, origin, pagePath));
  });
}

app.get("/sitemap.xml", (c) => {
  const origin = new URL(c.req.url).origin;
  return c.body(renderSitemapXml(origin), 200, { "Content-Type": "application/xml; charset=utf-8" });
});

app.get("/health", (c) =>
  c.json({
    status: "ok",
    service: c.env?.APP_NAME ?? "MailAuth Audit API",
    version: "1.0.0",
    timestamp: new Date().toISOString(),
  })
);

app.get("/openapi.json", (c) => {
  const origin = new URL(c.req.url).origin;
  return c.json(buildOpenApiSpec(origin));
});

app.get("/robots.txt", (c) => {
  const origin = new URL(c.req.url).origin;
  return c.text(`User-agent: *\nAllow: /\nDisallow: /v1/\nDisallow: /api/\nSitemap: ${origin}/sitemap.xml\n`);
});

function parseSelectorsParam(raw?: string): string[] | undefined {
  if (!raw) return undefined;
  const list = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 10);
  return list.length > 0 ? list : undefined;
}

// Public demo endpoint strictly for the interactive web checker UI
app.get("/api/demo/audit", async (c) => {
  if (c.env?.PUBLIC_DEMO_ENABLED === "false") {
    return c.json({ error: "Public demo is disabled." }, 403);
  }
  const ip = c.req.header("cf-connecting-ip") ?? c.req.header("x-forwarded-for") ?? "local";
  if (!checkDemoRateLimit(ip)) {
    return c.json(
      {
        error: "Demo rate limit reached (8 checks/min). Get a free API key on RapidAPI for programmatic access.",
      },
      429
    );
  }

  const domain = c.req.query("domain");
  if (!domain) {
    return c.json({ error: "Missing required query parameter: domain" }, 400);
  }

  try {
    const report = await auditDomain(domain, {
      selectors: parseSelectorsParam(c.req.query("selectors")),
    });
    return c.json(report);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Invalid domain" }, 400);
  }
});

// Paid API: Full domain audit
app.get("/v1/audit", async (c) => {
  const domain = c.req.query("domain");
  if (!domain) {
    return c.json({ error: "Missing required query parameter: domain" }, 400);
  }
  try {
    const report = await auditDomain(domain, {
      selectors: parseSelectorsParam(c.req.query("selectors")),
    });
    return c.json(report);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Audit error" }, 400);
  }
});

// Paid API: Focused SPF recursive 10-lookup check
app.get("/v1/spf", async (c) => {
  const domain = c.req.query("domain");
  if (!domain) {
    return c.json({ error: "Missing required query parameter: domain" }, 400);
  }
  try {
    const report = await auditDomain(domain);
    return c.json({
      domain: report.domain,
      audited_at: report.audited_at,
      spf: report.checks.spf,
      issues: report.issues.filter((i) => i.category === "spf"),
      recommended_dns_records: report.recommended_dns_records.filter((r) => r.host === report.domain),
    });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "SPF audit error" }, 400);
  }
});

// Paid API: Focused DMARC check
app.get("/v1/dmarc", async (c) => {
  const domain = c.req.query("domain");
  if (!domain) {
    return c.json({ error: "Missing required query parameter: domain" }, 400);
  }
  try {
    const report = await auditDomain(domain);
    return c.json({
      domain: report.domain,
      audited_at: report.audited_at,
      dmarc: report.checks.dmarc,
      issues: report.issues.filter((i) => i.category === "dmarc"),
      recommended_dns_records: report.recommended_dns_records.filter((r) => r.host.startsWith("_dmarc.")),
    });
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "DMARC audit error" }, 400);
  }
});

// Paid API: Bulk domain audit (up to 25 domains)
app.post("/v1/audit/bulk", async (c) => {
  let body: { domains?: unknown; selectors?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "Request body must be valid JSON" }, 400);
  }

  if (!Array.isArray(body.domains) || body.domains.length === 0) {
    return c.json({ error: "`domains` must be a non-empty array of domain strings" }, 400);
  }
  if (body.domains.length > 25) {
    return c.json({ error: "Maximum 25 domains per bulk request" }, 400);
  }

  const selectors = Array.isArray(body.selectors)
    ? body.selectors.map(String).slice(0, 10)
    : undefined;

  const started = Date.now();
  const settled = await Promise.all(
    body.domains.map(async (raw) => {
      const input = String(raw ?? "");
      try {
        const report = await auditDomain(input, { selectors });
        return { ok: true as const, domain: report.domain, report };
      } catch (err) {
        return {
          ok: false as const,
          domain: input,
          error: err instanceof Error ? err.message : "Audit failed",
        };
      }
    })
  );

  const succeeded = settled.filter((r) => r.ok);
  const avgScore =
    succeeded.length > 0
      ? Math.round(succeeded.reduce((sum, r) => sum + r.report.score, 0) / succeeded.length)
      : 0;

  return c.json({
    audited_at: new Date().toISOString(),
    duration_ms: Date.now() - started,
    total_requested: body.domains.length,
    total_succeeded: succeeded.length,
    average_score: avgScore,
    results: settled,
  });
});

// MCP JSON-RPC 2.0 endpoint for AI agents
app.post("/mcp", async (c) => {
  const adminKey = c.env?.ADMIN_API_KEY;
  if (adminKey) {
    const incoming = c.req.header("x-api-key") ?? c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
    if (incoming !== adminKey) {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "Unauthorized" } }, 401);
    }
  }
  let body: Record<string, unknown>;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const response = await handleMcpRequest(body);
  return c.json(response);
});

export default app;
