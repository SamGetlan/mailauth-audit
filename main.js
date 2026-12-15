import { Actor } from "apify";

await Actor.init();

const input = (await Actor.getInput()) || {};
const domains = Array.isArray(input.domains) ? input.domains : [];
const selectors = Array.isArray(input.selectors) ? input.selectors : undefined;

const API_BASE = (process.env.MAILAUTH_API_URL || "https://mailauth-api.getlancreations.workers.dev").replace(/\/$/, "");
const API_KEY = process.env.MAILAUTH_API_KEY || "";

if (domains.length === 0) {
  throw new Error("Provide at least one domain in `domains`.");
}

// Process in batches of 10 against our Cloudflare Worker API and bill Pay-Per-Event per audited domain
const BATCH_SIZE = 10;
for (let i = 0; i < domains.length; i += BATCH_SIZE) {
  const chunk = domains.slice(i, i + BATCH_SIZE);
  const res = await fetch(`${API_BASE}/v1/audit/bulk`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(API_KEY ? { "X-API-Key": API_KEY } : {}),
    },
    body: JSON.stringify({ domains: chunk, selectors }),
  });

  if (!res.ok) {
    throw new Error(`MailAuth API error (${res.status}): ${await res.text()}`);
  }

  const data = await res.json();
  for (const item of data.results || []) {
    await Actor.pushData(item.ok ? item.report : { domain: item.domain, error: item.error }, "domain-audited");
  }
}

await Actor.exit();
