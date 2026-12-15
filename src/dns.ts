import type { DnsAnswer, DnsQueryResult, DnsRecordType, DnsResolver } from "./types.js";

const DNS_TYPE_MAP: Record<DnsRecordType, number> = {
  A: 1,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  DS: 43,
  CAA: 257,
};

interface DohJsonResponse {
  Status?: number;
  AD?: boolean;
  Answer?: Array<{
    name?: string;
    type?: number;
    TTL?: number;
    data?: string;
  }>;
}

/**
 * Normalizes a raw domain, email address, or URL into a clean lowercase FQDN.
 * Throws if invalid or disallowed (e.g., localhost/IP).
 */
export function normalizeDomain(input: string): string {
  let cleaned = input.trim().toLowerCase();
  if (!cleaned) {
    throw new Error("Domain is required");
  }

  // Extract domain from email address if provided
  if (cleaned.includes("@") && !cleaned.includes("://")) {
    const parts = cleaned.split("@");
    cleaned = parts[parts.length - 1] ?? "";
  }

  // Strip protocol/path if URL was provided
  if (cleaned.includes("://")) {
    try {
      cleaned = new URL(cleaned).hostname.toLowerCase();
    } catch {
      throw new Error("Invalid domain or URL format");
    }
  } else {
    cleaned = cleaned.split("/")[0] ?? "";
    cleaned = cleaned.split(":")[0] ?? "";
  }

  cleaned = cleaned.replace(/\.+$/, "");

  if (
    cleaned.length < 3 ||
    cleaned.length > 253 ||
    !cleaned.includes(".") ||
    cleaned.startsWith(".") ||
    cleaned.includes("..")
  ) {
    throw new Error(`Invalid domain name: "${input}"`);
  }

  // Reject raw IPv4/IPv6 addresses
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) || cleaned.includes(":")) {
    throw new Error("IP addresses are not supported; provide a domain name");
  }

  // Reject private/local TLDs
  const labels = cleaned.split(".");
  const tld = labels[labels.length - 1] ?? "";
  if (["localhost", "local", "internal", "lan", "home", "arpa"].includes(tld)) {
    throw new Error(`Private or reserved domain not allowed: "${cleaned}"`);
  }

  const labelRegex = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) {
      throw new Error(`Invalid domain label "${label}" in "${cleaned}"`);
    }
  }

  return cleaned;
}

/**
 * Unquotes TXT record segments returned by DNS-over-HTTPS resolvers.
 * DoH encodes multi-string TXT records as `"part1" "part2"`.
 */
export function parseTxtData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) {
    return trimmed;
  }
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      if (inQuotes) {
        parts.push(current);
        current = "";
        inQuotes = false;
      } else {
        inQuotes = true;
      }
      continue;
    }
    if (inQuotes) {
      current += ch;
    }
  }
  if (current.length > 0) {
    parts.push(current);
  }
  return parts.join("");
}

export class DohDnsResolver implements DnsResolver {
  private cache = new Map<string, Promise<DnsQueryResult>>();
  private timeoutMs: number;

  constructor(timeoutMs = 4500) {
    this.timeoutMs = timeoutMs;
  }

  async query(name: string, type: DnsRecordType): Promise<DnsQueryResult> {
    const key = `${name.toLowerCase()}::${type}`;
    const cached = this.cache.get(key);
    if (cached) {
      return cached;
    }
    const promise = this.queryWithFallback(name.toLowerCase(), type);
    this.cache.set(key, promise);
    return promise;
  }

  private async queryWithFallback(name: string, type: DnsRecordType): Promise<DnsQueryResult> {
    const endpoints = [
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
    ];

    let lastError = "DNS resolution failed";
    for (const url of endpoints) {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        const response = await fetch(url, {
          headers: {
            Accept: "application/dns-json",
          },
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (!response.ok) {
          lastError = `DoH HTTP ${response.status}`;
          continue;
        }

        const json = (await response.json()) as DohJsonResponse;
        const expectedType = DNS_TYPE_MAP[type];
        const answers: DnsAnswer[] = (json.Answer ?? [])
          .filter((a) => typeof a.data === "string" && (a.type === expectedType || type === "CNAME"))
          .map((a) => ({
            name: (a.name ?? name).replace(/\.$/, ""),
            type: a.type ?? expectedType,
            TTL: a.TTL ?? 0,
            data: type === "TXT" ? parseTxtData(a.data!) : a.data!.trim(),
          }));

        return {
          status: json.Status ?? 0,
          ad: Boolean(json.AD),
          answers,
        };
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
      }
    }

    return {
      status: 2, // SERVFAIL
      ad: false,
      answers: [],
      error: lastError,
    };
  }
}
