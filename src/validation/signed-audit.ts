import { sign, verify, type KeyObject } from "node:crypto";
import { canonicalize, digest } from "./canonical.js";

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

export function verifyAudit(input: unknown, trustedKey: KeyObject): boolean {
  try {
    if (trustedKey.type !== "public" || trustedKey.asymmetricKeyType !== "ed25519") return false;
    if (typeof input !== "object" || input === null) return false;
    const a = input as Partial<SignedAudit>;
    if (Object.keys(a).sort().join(",") !== "digest,payload,signature,version") return false;
    if (a.version !== "audit-v1" || typeof a.payload !== "string" || typeof a.digest !== "string" || typeof a.signature !== "string") return false;
    if (canonicalize(JSON.parse(a.payload)) !== a.payload || digest(a.payload) !== a.digest) return false;
    const sig = Buffer.from(a.signature, "base64");
    if (sig.length !== 64 || sig.toString("base64") !== a.signature) return false;
    return verify(null, message(a.version, a.payload, a.digest), trustedKey, sig);
  } catch { return false; }
}
