export interface SeoPageConfig {
  path: string;
  title: string;
  metaDescription: string;
  h1: string;
  subtitle: string;
  defaultDomain?: string;
}

export const MAILAUTH_SEO_PAGES: Record<string, SeoPageConfig> = {
  "/": {
    path: "/",
    title: "MailAuth Audit — Free SPF 10-Lookup, DMARC, DKIM & MTA-STS Checker + API",
    metaDescription:
      "Instant email deliverability & authentication grader. Recursively check RFC 7208 SPF 10-lookup limits, DMARC policy, DKIM key strength, MTA-STS, TLS-RPT, and BIMI — with a developer REST & MCP API.",
    h1: "Email Deliverability & Auth Grader for Developers",
    subtitle:
      "Audit any domain's SPF 10-lookup chain, DMARC, DKIM key strength, MTA-STS, TLS-RPT, BIMI, and MX providers in under a second—complete with copy-paste DNS fixes.",
  },
  "/spf-lookup-checker": {
    path: "/spf-lookup-checker",
    title: "Free SPF 10-DNS-Lookup Checker — Catch RFC 7208 PermErrors Online + API",
    metaDescription:
      "Recursively trace every SPF include and redirect mechanism, count exact RFC 7208 DNS lookups and void lookups, detect circular loops, and prevent silent SPF PermError delivery failures.",
    h1: "Recursive SPF 10-DNS-Lookup Limit Checker",
    subtitle:
      "RFC 7208 breaks email delivery when recursive SPF includes exceed 10 DNS lookups. Trace your full include tree, count void lookups, and catch PermErrors automatically via web or API.",
  },
  "/dmarc-checker": {
    path: "/dmarc-checker",
    title: "Free DMARC Policy, Alignment & Reporting Checker + API — MailAuth Audit",
    metaDescription:
      "Inspect _dmarc TXT records for p=reject/quarantine enforcement, subdomain protection (sp=), pct rollout, adkim/aspf alignment, and rua/ruf reporting URIs with copy-paste fixes.",
    h1: "DMARC Policy, Alignment & Reporting Auditor",
    subtitle:
      "Verify Google & Yahoo bulk-sender DMARC compliance, detect monitoring-only p=none gaps, audit subdomain spoofing exposure, and generate ready-to-paste DNS records.",
  },
  "/mta-sts-checker": {
    path: "/mta-sts-checker",
    title: "Free MTA-STS & TLS-RPT Validator — Check .well-known/mta-sts.txt MX Alignment",
    metaDescription:
      "Validate RFC 8461 MTA-STS DNS records, fetch https://mta-sts.domain/.well-known/mta-sts.txt without redirects, verify wildcard MX host alignment, and inspect RFC 8460 TLS-RPT.",
    h1: "MTA-STS & SMTP TLS-RPT Policy Validator",
    subtitle:
      "Verify your _mta-sts TXT record, confirm your HTTPS policy file serves cleanly without RFC-forbidden redirects, and verify every live MX host matches your MTA-STS policy patterns.",
  },
  "/dkim-key-checker": {
    path: "/dkim-key-checker",
    title: "Free DKIM Selector & RSA 2048-Bit Key Length Checker + API",
    metaDescription:
      "Probe common or custom DKIM selectors, measure exact RSA bit length (1024 vs 2048 vs 4096) or Ed25519 keys from ASN.1 DER, and catch revoked or testing-mode (t=y) keys.",
    h1: "DKIM Selector & Cryptographic Key-Length Checker",
    subtitle:
      "Automatically probe provider-matched DKIM selectors (Google Workspace, Microsoft 365, Postmark, Resend, Mandrill) or check custom selectors to flag weak 1024-bit RSA keys.",
  },
};

export function renderSitemapXml(baseUrl: string): string {
  const clean = baseUrl.replace(/\/$/, "");
  const today = new Date().toISOString().slice(0, 10);
  const urls = Object.keys(MAILAUTH_SEO_PAGES)
    .map(
      (p) =>
        `  <url><loc>${clean}${p === "/" ? "" : p}</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>${p === "/" ? "1.0" : "0.8"}</priority></url>`
    )
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>`;
}

export function renderLandingHtml(
  rapidApiUrl: string,
  baseUrl: string,
  pagePath = "/"
): string {
  const page = MAILAUTH_SEO_PAGES[pagePath] ?? MAILAUTH_SEO_PAGES["/"]!;
  const safeRapidUrl = rapidApiUrl.replace(/"/g, "&quot;");
  const safeBaseUrl = baseUrl.replace(/\/$/, "").replace(/"/g, "&quot;");
  const canonical = `${safeBaseUrl}${page.path === "/" ? "" : page.path}`;
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "WebApplication",
    name: "MailAuth Audit",
    url: canonical,
    applicationCategory: "DeveloperApplication",
    operatingSystem: "Any",
    description: page.metaDescription,
    offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(page.title)}</title>
  <meta name="description" content="${esc(page.metaDescription)}" />
  <link rel="canonical" href="${canonical}" />
  <meta property="og:title" content="${esc(page.title)}" />
  <meta property="og:description" content="${esc(page.metaDescription)}" />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="${canonical}" />
  <script type="application/ld+json">${jsonLd}</script>
  <style>
    :root {
      --bg: #0b0f17;
      --card: #121826;
      --border: #1f293d;
      --text: #e6edf7;
      --muted: #93a4be;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --good: #10b981;
      --warn: #f59e0b;
      --bad: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: radial-gradient(circle at top, #131d33 0%, var(--bg) 52%);
      color: var(--text);
      line-height: 1.55;
      min-height: 100vh;
    }
    .wrap { max-width: 960px; margin: 0 auto; padding: 36px 20px 72px; }
    header { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 40px; flex-wrap: wrap; }
    .brand { font-weight: 700; font-size: 1.15rem; letter-spacing: -0.02em; display: flex; align-items: center; gap: 10px; color: var(--text); text-decoration: none; }
    .badge { font-size: 0.72rem; background: rgba(59,130,246,0.18); color: #93c5fd; padding: 3px 8px; border-radius: 999px; border: 1px solid rgba(59,130,246,0.35); }
    nav { display: flex; gap: 14px; align-items: center; font-size: 0.88rem; flex-wrap: wrap; }
    nav a { color: var(--muted); text-decoration: none; }
    nav a:hover { color: var(--text); }
    .btn-cta { background: var(--accent); color: #fff !important; padding: 8px 14px; border-radius: 8px; font-weight: 600; }
    .btn-cta:hover { background: var(--accent-hover); }
    h1 { font-size: clamp(1.85rem, 4vw, 2.7rem); line-height: 1.15; margin: 0 0 14px; letter-spacing: -0.03em; }
    .sub { color: var(--muted); font-size: 1.04rem; max-width: 740px; margin: 0 0 26px; }
    .search-box {
      display: flex; gap: 10px; flex-wrap: wrap;
      background: var(--card); border: 1px solid var(--border);
      padding: 12px; border-radius: 14px; box-shadow: 0 12px 32px rgba(0,0,0,0.35);
    }
    .search-box input {
      flex: 1; min-width: 220px; background: #0b101b; border: 1px solid var(--border);
      color: var(--text); font-size: 1rem; padding: 12px 14px; border-radius: 10px; outline: none;
    }
    .search-box input:focus { border-color: var(--accent); }
    .search-box button {
      background: var(--accent); color: #fff; border: none; padding: 12px 22px;
      border-radius: 10px; font-weight: 600; font-size: 0.98rem; cursor: pointer;
    }
    .search-box button:hover { background: var(--accent-hover); }
    .search-box button:disabled { opacity: 0.6; cursor: wait; }
    .examples { margin-top: 10px; font-size: 0.85rem; color: var(--muted); display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .examples button { background: none; border: 1px solid var(--border); color: var(--muted); padding: 3px 9px; border-radius: 6px; cursor: pointer; font-size: 0.82rem; }
    .examples button:hover { color: var(--text); border-color: var(--accent); }
    #result { margin-top: 28px; display: none; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 18px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .score-hero { display: flex; align-items: center; justify-content: space-between; gap: 20px; flex-wrap: wrap; margin-bottom: 18px; }
    .grade-pill { font-size: 2.2rem; font-weight: 800; width: 76px; height: 76px; border-radius: 16px; display: grid; place-items: center; background: rgba(16,185,129,0.16); color: var(--good); border: 1px solid rgba(16,185,129,0.4); }
    .grade-warn { background: rgba(245,158,11,0.16); color: var(--warn); border-color: rgba(245,158,11,0.4); }
    .grade-bad { background: rgba(239,68,68,0.16); color: var(--bad); border-color: rgba(239,68,68,0.4); }
    .metric-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .metric-val { font-size: 1.25rem; font-weight: 700; margin-top: 4px; }
    .issue { border-left: 3px solid var(--warn); padding: 10px 14px; background: rgba(255,255,255,0.02); border-radius: 6px; margin-bottom: 10px; }
    .issue.critical, .issue.high { border-left-color: var(--bad); }
    .issue.low, .issue.info { border-left-color: var(--accent); }
    .issue-title { font-weight: 600; font-size: 0.95rem; }
    .issue-detail { color: var(--muted); font-size: 0.88rem; margin: 4px 0; }
    .issue-fix { color: #93c5fd; font-size: 0.86rem; }
    pre { background: #080c14; border: 1px solid var(--border); padding: 14px; border-radius: 10px; overflow-x: auto; font-size: 0.84rem; color: #cbd5e1; }
    .api-banner { margin-top: 38px; background: linear-gradient(135deg, rgba(59,130,246,0.14), rgba(16,185,129,0.1)); border: 1px solid rgba(59,130,246,0.35); border-radius: 14px; padding: 24px; }
    .api-banner h2 { margin: 0 0 8px; font-size: 1.3rem; }
    .tools-nav { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 26px; }
    .tools-nav a { color: var(--muted); font-size: 0.84rem; text-decoration: none; border: 1px solid var(--border); padding: 6px 11px; border-radius: 8px; }
    .tools-nav a:hover { color: var(--text); border-color: var(--accent); }
    .err-msg { color: #fca5a5; background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.3); padding: 12px 16px; border-radius: 10px; margin-top: 16px; display: none; }
    footer { margin-top: 48px; font-size: 0.84rem; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; border-top: 1px solid var(--border); padding-top: 18px; }
    footer a { color: var(--muted); }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/">
        <span>MailAuth Audit</span>
        <span class="badge">REST + MCP API</span>
      </a>
      <nav>
        <a href="/spf-lookup-checker">SPF Checker</a>
        <a href="/dmarc-checker">DMARC</a>
        <a href="/dkim-key-checker">DKIM</a>
        <a href="/mta-sts-checker">MTA-STS</a>
        <a href="https://github.com/SamGetlan/mailauth-audit" target="_blank" rel="noopener">GitHub CLI</a>
        <a class="btn-cta" href="${safeRapidUrl}" target="_blank" rel="noopener">Get API Key</a>
      </nav>
    </header>

    <h1>${esc(page.h1)}</h1>
    <p class="sub">${esc(page.subtitle)}</p>

    <form id="auditForm" class="search-box">
      <input id="domainInput" type="text" placeholder="Enter domain (e.g. stripe.com)" required autocomplete="off" />
      <input id="selectorInput" type="text" placeholder="DKIM selectors (optional, e.g. google)" style="max-width: 240px;" autocomplete="off" />
      <button id="submitBtn" type="submit">Audit Domain</button>
    </form>

    <div class="examples">
      <span>Try:</span>
      <button type="button" onclick="runSample('stripe.com')">stripe.com</button>
      <button type="button" onclick="runSample('github.com')">github.com</button>
      <button type="button" onclick="runSample('cloudflare.com')">cloudflare.com</button>
      <button type="button" onclick="runSample('example.com')">example.com</button>
    </div>

    <div id="errorBox" class="err-msg"></div>
    <div id="result"></div>

    <section id="api" class="api-banner">
      <h2>Automate Domain Audits in Your SaaS, CRM, or CI/CD</h2>
      <p style="color: var(--muted); margin-top: 0;">
        Audit single domains or batches of up to 25 domains per request via REST or Model Context Protocol (<code>POST /mcp</code>).
        Free tier includes 100 API calls/month; Pro unlocks bulk domain auditing at \$15/mo.
      </p>
      <pre><code>curl "https://mailauth-audit-spf-10-lookup-dmarc-dkim-mta-sts.p.rapidapi.com/v1/audit?domain=stripe.com" \\
  -H "X-RapidAPI-Key: YOUR_API_KEY"</code></pre>
      <div style="display:flex; gap:12px; flex-wrap:wrap; margin-top:14px;">
        <a class="btn-cta" href="${safeRapidUrl}" target="_blank" rel="noopener">Start Free on RapidAPI</a>
        <a href="/openapi.json" style="color:var(--text); padding:8px 14px; border:1px solid var(--border); border-radius:8px; text-decoration:none; font-size:0.92rem;">Download OpenAPI JSON</a>
      </div>
    </section>

    <div class="tools-nav">
      <a href="/spf-lookup-checker">SPF 10-Lookup Checker</a>
      <a href="/dmarc-checker">DMARC Policy Grader</a>
      <a href="/dkim-key-checker">DKIM RSA Key-Length Checker</a>
      <a href="/mta-sts-checker">MTA-STS &amp; TLS-RPT Validator</a>
      <a href="https://euinvoice-api.getlancreations.workers.dev" target="_blank" rel="noopener">EU E-Invoice Guard API &rarr;</a>
    </div>

    <footer>
      <span>MailAuth Audit API &mdash; Deterministic RFC 7208 / 7489 / 8461 Email Authentication Engine</span>
      <span><a href="/health">Status</a> &middot; <a href="/openapi.json">OpenAPI</a> &middot; <a href="/sitemap.xml">Sitemap</a></span>
    </footer>
  </div>

  <script>
    const form = document.getElementById('auditForm');
    const domainInput = document.getElementById('domainInput');
    const selectorInput = document.getElementById('selectorInput');
    const submitBtn = document.getElementById('submitBtn');
    const errorBox = document.getElementById('errorBox');
    const resultEl = document.getElementById('result');

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    function runSample(d) {
      domainInput.value = d;
      selectorInput.value = '';
      form.requestSubmit();
    }

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const domain = domainInput.value.trim();
      if (!domain) return;
      errorBox.style.display = 'none';
      resultEl.style.display = 'none';
      submitBtn.disabled = true;
      submitBtn.textContent = 'Auditing...';

      try {
        const params = new URLSearchParams({ domain });
        if (selectorInput.value.trim()) params.set('selectors', selectorInput.value.trim());
        const res = await fetch('/api/demo/audit?' + params.toString());
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Audit failed');

        const pillCls = data.score >= 82 ? '' : data.score >= 60 ? 'grade-warn' : 'grade-bad';
        const c = data.checks;
        const issuesHtml = data.issues.length
          ? data.issues.map(i =>
              '<div class="issue ' + esc(i.severity) + '">' +
                '<div class="issue-title">[' + esc(i.severity.toUpperCase()) + '] ' + esc(i.title) + '</div>' +
                '<div class="issue-detail">' + esc(i.detail) + '</div>' +
                '<div class="issue-fix">Fix: ' + esc(i.remediation) + '</div>' +
              '</div>'
            ).join('')
          : '<p style="color:var(--good)">No issues found!</p>';

        const recsHtml = data.recommended_dns_records.length
          ? '<div class="card" style="margin-top:14px;"><div class="metric-label" style="margin-bottom:10px;">Recommended Copy-Paste DNS Records</div>' +
            data.recommended_dns_records.map(r =>
              '<pre><code>' + esc(r.type + '  ' + r.host + '  "' + r.value + '"') + '\\n# ' + esc(r.reason) + '</code></pre>'
            ).join('') + '</div>'
          : '';

        resultEl.innerHTML =
          '<div class="card score-hero">' +
            '<div style="display:flex;align-items:center;gap:16px;">' +
              '<div class="grade-pill ' + pillCls + '">' + esc(data.grade) + '</div>' +
              '<div>' +
                '<div style="font-size:1.25rem;font-weight:700;">' + esc(data.domain) + ' &mdash; ' + esc(data.score) + '/100</div>' +
                '<div style="color:var(--muted);font-size:0.92rem;">' + esc(data.summary) + '</div>' +
              '</div>' +
            '</div>' +
            '<div style="text-align:right;font-size:0.84rem;color:var(--muted);">Risk: <strong style="color:var(--text);">' + esc(data.deliverability_risk.toUpperCase()) + '</strong><br/>' + esc(data.duration_ms) + ' ms</div>' +
          '</div>' +
          '<div class="grid">' +
            '<div class="card"><div class="metric-label">SPF Lookups</div><div class="metric-val">' + esc(c.spf.found ? c.spf.dns_lookups + ' / 10 (' + (c.spf.all_qualifier || 'none') + 'all)' : 'Missing') + '</div></div>' +
            '<div class="card"><div class="metric-label">DMARC Policy</div><div class="metric-val">' + esc(c.dmarc.found ? 'p=' + c.dmarc.policy + ' (' + c.dmarc.percentage + '%)' : 'Missing') + '</div></div>' +
            '<div class="card"><div class="metric-label">DKIM Key</div><div class="metric-val">' + esc(c.dkim.valid_key_found ? c.dkim.strongest_key_bits + '-bit (' + c.dkim.found_selectors.length + ' found)' : 'Not detected') + '</div></div>' +
            '<div class="card"><div class="metric-label">MTA-STS / TLS-RPT</div><div class="metric-val">' + esc((c.mta_sts.mode || 'none') + ' / ' + (c.tls_rpt.found ? 'yes' : 'no')) + '</div></div>' +
          '</div>' +
          '<div class="card"><div class="metric-label" style="margin-bottom:12px;">Findings (' + data.issues.length + ')</div>' + issuesHtml + '</div>' +
          recsHtml +
          '<details style="margin-top:14px;"><summary style="cursor:pointer;color:var(--muted);font-size:0.88rem;">View raw API JSON response</summary><pre><code>' + esc(JSON.stringify(data, null, 2)) + '</code></pre></details>';
        resultEl.style.display = 'block';
      } catch (err) {
        errorBox.textContent = err.message || 'Request failed';
        errorBox.style.display = 'block';
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Audit Domain';
      }
    });
  </script>
</body>
</html>`;
}
