export function buildOpenApiSpec(serverUrl: string) {
  return {
    openapi: "3.0.3",
    info: {
      title: "MailAuth Audit API",
      version: "1.0.0",
      description:
        "Deep Email Authentication & Domain Deliverability Audit API. Recursively traces SPF records against the RFC 7208 10-DNS-lookup limit, grades DMARC policy & alignment, probes DKIM key strength (RSA bit length / Ed25519), validates MTA-STS & TLS-RPT, checks BIMI & MX providers, and returns copy-paste DNS fix records.",
    },
    servers: [{ url: serverUrl }],
    paths: {
      "/v1/audit": {
        get: {
          operationId: "auditDomain",
          summary: "Full email authentication & deliverability audit",
          description:
            "Audits MX, SPF (with recursive include tree & 10-lookup check), DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, and DNSSEC/CAA for a domain.",
          parameters: [
            {
              name: "domain",
              in: "query",
              required: true,
              schema: { type: "string", example: "stripe.com" },
              description: "Domain name, URL, or email address to audit.",
            },
            {
              name: "selectors",
              in: "query",
              required: false,
              schema: { type: "string", example: "google,selector1" },
              description:
                "Optional comma-separated DKIM selectors (max 10). When omitted, auto-probes provider-matched and common selectors.",
            },
          ],
          responses: {
            "200": {
              description: "Structured domain email authentication audit report.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
            "400": { description: "Invalid or missing domain parameter." },
            "401": { description: "Unauthorized request." },
          },
        },
      },
      "/v1/spf": {
        get: {
          operationId: "auditSpf",
          summary: "Recursive SPF 10-DNS-lookup checker",
          description:
            "Traces all SPF include/redirect chains, counts exact RFC 7208 DNS lookups and void lookups, and detects PermError conditions.",
          parameters: [
            {
              name: "domain",
              in: "query",
              required: true,
              schema: { type: "string", example: "github.com" },
              description: "Domain name to inspect SPF record for.",
            },
          ],
          responses: {
            "200": { description: "Recursive SPF lookup report and include tree." },
            "400": { description: "Invalid domain." },
          },
        },
      },
      "/v1/dmarc": {
        get: {
          operationId: "auditDmarc",
          summary: "DMARC policy & reporting audit",
          description:
            "Parses and grades _dmarc.<domain> policy enforcement, subdomain protection, alignment, and reporting URIs.",
          parameters: [
            {
              name: "domain",
              in: "query",
              required: true,
              schema: { type: "string", example: "stripe.com" },
              description: "Domain name to inspect DMARC record for.",
            },
          ],
          responses: {
            "200": { description: "DMARC audit report." },
            "400": { description: "Invalid domain." },
          },
        },
      },
      "/v1/audit/bulk": {
        post: {
          operationId: "auditBulkDomains",
          summary: "Bulk domain email auth audit (up to 25 domains)",
          description:
            "Audits up to 25 domains in parallel and returns individual scores, grades, and critical issues for each domain.",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["domains"],
                  properties: {
                    domains: {
                      type: "array",
                      maxItems: 25,
                      items: { type: "string" },
                      example: ["stripe.com", "github.com", "cloudflare.com"],
                    },
                    selectors: {
                      type: "array",
                      maxItems: 10,
                      items: { type: "string" },
                    },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Batch audit results with summary metrics." },
            "400": { description: "Invalid payload or >25 domains." },
          },
        },
      },
      "/health": {
        get: {
          operationId: "healthCheck",
          summary: "Service health status",
          responses: {
            "200": { description: "OK" },
          },
        },
      },
    },
  };
}
