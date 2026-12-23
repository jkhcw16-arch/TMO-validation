import { sign, verify, type KeyObject } from "node:crypto";
import { canonicalize, digest } from "./canonical.js";
import { checkAuditRecordLimits, type AuditRuntimeLimits } from "./audit-runtime-limits.js";

export interface SignedAudit {
  readonly version: "audit-v1";
  readonly payload: string;
  readonly digest: string;
  readonly signature: string;
}

function message(version: string, payload: string, hash: string): Buffer {
  return Buffer.from(canonicalize({ version, payload, digest: hash }), "utf8");
}

export function signAudit(record: unknown, key: KeyObject): SignedAudit {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new TypeError("Ed25519 private key required");
  const payload = canonicalize(record);
  const hash = digest(payload);
  return Object.freeze({ version: "audit-v1", payload, digest: hash,
    signature: sign(null, message("audit-v1", payload, hash), key).toString("base64") });
}

/**
 * Internal authentication primitive: parse the exact signed payload once.
 * The returned JSON is detached from the input and belongs to this invocation.
 * No caller-provided digest, parsed object, or verification flag is trusted.
 * Optional runtime limits bound the decoded payload before canonicalization.
 */
export function authenticateAuditPayload(
  input: unknown,
  trustedKey: KeyObject,
  limits?: AuditRuntimeLimits
): { readonly payload: unknown } | null {
  try {
    if (trustedKey.type !== "public" || trustedKey.asymmetricKeyType !== "ed25519") return null;
    if (typeof input !== "object" || input === null) return null;
    if (Object.keys(input).sort().join(",") !== "digest,payload,signature,version") return null;
    const { version, payload, digest: hash, signature } = input as Partial<SignedAudit>;
    if (version !== "audit-v1" || typeof payload !== "string" || typeof hash !== "string" || typeof signature !== "string") return null;
    const parsed: unknown = JSON.parse(payload);
    if (limits !== undefined && checkAuditRecordLimits(parsed, limits).status !== "WITHIN_LIMITS") return null;
    // digest(string) hashes the canonical JSON string, not the raw UTF-8 string.
    if (canonicalize(parsed) !== payload || digest(payload) !== hash) return null;
    const sig = Buffer.from(signature, "base64");
    if (sig.length !== 64 || sig.toString("base64") !== signature) return null;
    if (!verify(null, message(version, payload, hash), trustedKey, sig)) return null;
    return { payload: parsed };
  } catch { return null; }
}

export function verifyAudit(input: unknown, trustedKey: KeyObject): boolean {
  return authenticateAuditPayload(input, trustedKey) !== null;
}
