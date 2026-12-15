import type {
  AuditIssue,
  DkimAuditResult,
  DkimSelectorResult,
  DnsResolver,
} from "./types.js";
import { detectProviderSelectors } from "./mx.js";

const COMMON_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "default",
  "dkim",
  "k1",
  "s1",
  "s2",
  "mail",
  "mandrill",
  "resend",
  "pm",
  "protonmail",
  "zmail",
  "sig1",
  "smtp",
  "20230601",
  "20221208",
];

function parseDkimTags(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim().toLowerCase();
    const v = trimmed.slice(eq + 1).trim();
    if (k) tags[k] = v;
  }
  return tags;
}

/**
 * Estimates cryptographic key bit length from a DKIM `p=` Base64 public key.
 * For RSA SubjectPublicKeyInfo DER:
 *  - 512-bit  ~ 94 bytes
 *  - 1024-bit ~ 162 bytes
 *  - 2048-bit ~ 294 bytes
 *  - 4096-bit ~ 550 bytes
 * For Ed25519 raw public key: 32 bytes (256 bits).
 */
export function estimateDkimKeyBits(base64Key: string, keyType: string): number | null {
  const cleaned = base64Key.replace(/\s+/g, "");
  if (!cleaned) return null;
  // Base64 decoded byte length
  const padding = cleaned.endsWith("==") ? 2 : cleaned.endsWith("=") ? 1 : 0;
  const byteLen = Math.floor((cleaned.length * 3) / 4) - padding;
  if (byteLen <= 0) return null;

  if (keyType.toLowerCase() === "ed25519") {
    return 256;
  }

  // RSA SPKI DER overhead is ~24-38 bytes depending on modulus length
  if (byteLen < 110) return 512;
  if (byteLen < 200) return 1024;
  if (byteLen < 380) return 2048;
  return 4096;
}

async function checkSelector(
  domain: string,
  selector: string,
  resolver: DnsResolver
): Promise<DkimSelectorResult> {
  const host = `${selector}._domainkey.${domain}`;
  const txtRes = await resolver.query(host, "TXT");

  const dkimRecord = txtRes.answers
    .map((a) => a.data.trim())
    .find((t) => /(?:^|;\s*)(?:v=DKIM1|p=)/i.test(t));

  if (!dkimRecord) {
    return {
      selector,
      host,
      found: false,
      record: null,
      key_type: null,
      key_bits: null,
      revoked: false,
      testing_mode: false,
      valid: false,
    };
  }

  const tags = parseDkimTags(dkimRecord);
  const keyType = (tags["k"] ?? "rsa").toLowerCase();
  const publicKey = tags["p"];
  const revoked = publicKey !== undefined && publicKey.trim() === "";
  const testingMode = (tags["t"] ?? "")
    .split(":")
    .map((f) => f.trim().toLowerCase())
    .includes("y");
  const keyBits = publicKey && !revoked ? estimateDkimKeyBits(publicKey, keyType) : null;
  const valid = Boolean(publicKey && !revoked && keyBits !== null);

  return {
    selector,
    host,
    found: true,
    record: dkimRecord,
    key_type: keyType,
    key_bits: keyBits,
    revoked,
    testing_mode: testingMode,
    valid,
  };
}

export async function auditDkim(
  domain: string,
  resolver: DnsResolver,
  detectedProviders: string[],
  customSelectors: string[] | undefined,
  issues: AuditIssue[]
): Promise<DkimAuditResult> {
  const maxScore = 20;

  // Build prioritized selector list
  const ordered = new Set<string>();
  if (customSelectors && customSelectors.length > 0) {
    for (const s of customSelectors.slice(0, 10)) {
      const clean = s.trim().toLowerCase();
      if (/^[a-z0-9._-]{1,63}$/.test(clean)) {
        ordered.add(clean);
      }
    }
  } else {
    for (const s of detectProviderSelectors(detectedProviders)) {
      ordered.add(s);
    }
    for (const s of COMMON_SELECTORS) {
      ordered.add(s);
      if (ordered.size >= 14) break;
    }
  }

  const selectorsToCheck = Array.from(ordered);
  const results = await Promise.all(
    selectorsToCheck.map((sel) => checkSelector(domain, sel, resolver))
  );

  const foundSelectors = results.filter((r) => r.found);
  const validSelectors = foundSelectors.filter((r) => r.valid);

  let strongestBits: number | null = null;
  for (const s of validSelectors) {
    if (s.key_bits !== null && (strongestBits === null || s.key_bits > strongestBits)) {
      strongestBits = s.key_bits;
    }
  }

  let score = 0;
  if (validSelectors.length === 0) {
    if (customSelectors && customSelectors.length > 0) {
      issues.push({
        code: "DKIM_SELECTOR_NOT_FOUND",
        severity: "high",
        category: "dkim",
        title: `No valid DKIM key found for selector(s): ${selectorsToCheck.join(", ")}`,
        detail: `Checked ${selectorsToCheck.length} specified DKIM selector(s) on ${domain} and found no active public key.`,
        remediation: "Publish your mail provider's DKIM TXT/CNAME record and verify the selector name matches your outbound signer.",
      });
    } else {
      // Auto-probing cannot prove DKIM is absent if a custom selector is used, so award partial caution note
      score = 6;
      issues.push({
        code: "DKIM_NO_COMMON_SELECTOR",
        severity: "medium",
        category: "dkim",
        title: "No DKIM record found on common selectors",
        detail: `Probed ${selectorsToCheck.length} common DKIM selectors (${selectorsToCheck.slice(0, 6).join(", ")}...) and found none. Your domain may use a custom selector or lack DKIM signing.`,
        remediation: "Pass your exact DKIM selector via the `selectors` query parameter (check the `s=` tag in a sent email's DKIM-Signature header) or enable DKIM in your email provider.",
      });
    }
  } else {
    score = maxScore;

    const weakRsa = validSelectors.filter(
      (s) => s.key_type === "rsa" && s.key_bits !== null && s.key_bits < 2048
    );
    if (weakRsa.length > 0) {
      score -= 6;
      issues.push({
        code: "DKIM_WEAK_KEY",
        severity: "medium",
        category: "dkim",
        title: `Weak DKIM RSA key detected (<2048-bit) on selector(s): ${weakRsa.map((s) => s.selector).join(", ")}`,
        detail: `Found ${weakRsa[0]!.key_bits}-bit RSA key. Industry best practice and major mailbox providers recommend 2048-bit RSA or Ed25519 keys.`,
        remediation: "Rotate your DKIM key to 2048-bit RSA in your email provider's admin console.",
      });
    }

    const testingSelectors = validSelectors.filter((s) => s.testing_mode);
    if (testingSelectors.length > 0) {
      score -= 3;
      issues.push({
        code: "DKIM_TESTING_MODE",
        severity: "low",
        category: "dkim",
        title: `DKIM selector in testing mode (t=y): ${testingSelectors.map((s) => s.selector).join(", ")}`,
        detail: "The t=y flag tells receivers that the domain is testing DKIM and should not treat failures strictly.",
        remediation: "Remove t=y from your production DKIM TXT record.",
      });
    }
  }

  return {
    selectors_checked: selectorsToCheck,
    found_selectors: foundSelectors,
    valid_key_found: validSelectors.length > 0,
    strongest_key_bits: strongestBits,
    score: Math.max(0, score),
    max_score: maxScore,
  };
}
