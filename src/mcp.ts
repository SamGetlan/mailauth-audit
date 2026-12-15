import { auditDomain } from "./audit.js";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "audit_email_domain",
    description:
      "Run a full email authentication and deliverability audit on a domain (SPF recursive 10-lookup check, DMARC, DKIM key strength, MTA-STS, TLS-RPT, BIMI, MX provider detection, DNSSEC/CAA) and return a 0-100 score, issues, and copy-paste DNS fix records.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Domain name, URL, or email address to audit (e.g., stripe.com).",
        },
        selectors: {
          type: "array",
          items: { type: "string" },
          description: "Optional custom DKIM selectors to check (max 10).",
        },
      },
      required: ["domain"],
    },
  },
  {
    name: "check_spf_lookups",
    description:
      "Recursively trace a domain's SPF include/redirect tree and count exact RFC 7208 DNS lookups against the 10-lookup PermError limit.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Domain name to trace SPF lookups for.",
        },
      },
      required: ["domain"],
    },
  },
];

export async function handleMcpRequest(body: JsonRpcRequest): Promise<Record<string, unknown>> {
  const id = body.id ?? null;
  const method = body.method ?? "";

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: {
          name: "mailauth-audit-mcp",
          version: "1.0.0",
        },
      },
    };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const params = body.params ?? {};
    const name = String(params["name"] ?? "");
    const args = (params["arguments"] ?? {}) as Record<string, unknown>;

    try {
      if (name === "audit_email_domain") {
        const domain = String(args["domain"] ?? "");
        const selectors = Array.isArray(args["selectors"])
          ? args["selectors"].map(String)
          : undefined;
        const report = await auditDomain(domain, { selectors });
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
          },
        };
      }

      if (name === "check_spf_lookups") {
        const domain = String(args["domain"] ?? "");
        const report = await auditDomain(domain);
        const spfPayload = {
          domain: report.domain,
          spf: report.checks.spf,
          spf_issues: report.issues.filter((i) => i.category === "spf"),
        };
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(spfPayload, null, 2) }],
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: err instanceof Error ? err.message : String(err),
            },
          ],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Unsupported method: ${method}` },
  };
}
