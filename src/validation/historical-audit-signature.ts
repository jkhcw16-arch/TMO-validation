import type { KeyObject } from "node:crypto";
import { createPublicKey } from "node:crypto";
import { deriveAuditKeyId, type AuditKeyPurpose } from "./audit-key-registry.js";
import { restoreAuditKeyRegistryState } from "./audit-key-registry-state.js";
import { restoreAnchoredAuditKeyRegistry, type AnchoredRegistryTrust } from "./anchored-audit-key-registry.js";
import type { SqliteAuditKeyRegistry } from "./sqlite-audit-key-registry.js";
import type { SqliteAuditRegistryAnchor } from "./sqlite-audit-registry-anchor.js";
import { signAudit, verifyAudit, type SignedAudit } from "./signed-audit.js";
import { createImmutableSnapshot, type SnapshotValue } from "./immutable-snapshot.js";
import { canonicalize } from "./canonical.js";
import { checkAuditRecordLimits } from "./audit-runtime-limits.js";

export const HISTORICAL_AUDIT_SIGNATURE_SCHEMA = "TMO_HISTORICAL_AUDIT_SIGNATURE_V1" as const;
export interface HistoricalAuditStatement {
  readonly schema: typeof HISTORICAL_AUDIT_SIGNATURE_SCHEMA;
  readonly registryId: string;
  readonly keyId: string;
  readonly purpose: AuditKeyPurpose;
  readonly signedAt: number;
  readonly data: SnapshotValue;
}
export interface HistoricalAuditSignature {
  readonly statement: HistoricalAuditStatement;
  readonly proof: SignedAudit;
}
export interface HistoricalAuditTrust extends AnchoredRegistryTrust {
  readonly purpose: AuditKeyPurpose;
  // Independently established signing time, not merely the signer's claim.
  readonly trustedSigningTime: number;
}
export type HistoricalAuditResult =
  | { readonly status: "VERIFIED"; readonly statement: HistoricalAuditStatement; readonly registryHead: string }
  | { readonly status: "REJECTED"; readonly reason: string };
function reject(reason: string): HistoricalAuditResult {
  return Object.freeze({status:"REJECTED" as const,reason});
}
function validPurpose(p: unknown): p is AuditKeyPurpose {
  return p === "LINEAGE" || p === "SNAPSHOT" || p === "CHECKPOINT";
}
function time(t: unknown): t is number {
  return typeof t === "number" && Number.isSafeInteger(t) && t >= 0;
}
export function createHistoricalAuditSignature(privateKey: KeyObject, registryId: string, purpose: AuditKeyPurpose, signedAt: number, data: unknown): HistoricalAuditSignature {
  if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519" ||
      typeof registryId !== "string" || !registryId.trim() || !validPurpose(purpose) || !time(signedAt) ||
      checkAuditRecordLimits(data).status !== "WITHIN_LIMITS") throw new TypeError("Invalid historical signature input");
  const statement = Object.freeze({schema:HISTORICAL_AUDIT_SIGNATURE_SCHEMA,registryId,keyId:deriveAuditKeyId(createPublicKey(privateKey)),purpose,signedAt,data:createImmutableSnapshot(data).value});
  const envelope = Object.freeze({statement,proof:signAudit(statement,privateKey)});
  if (checkAuditRecordLimits(envelope).status !== "WITHIN_LIMITS") throw new RangeError("Signature resource limit");
  return envelope;
}
export function verifyHistoricalAuditSignature(input: unknown, registry: SqliteAuditKeyRegistry, anchor: SqliteAuditRegistryAnchor, trust: HistoricalAuditTrust): HistoricalAuditResult {
  try {
    if (!validPurpose(trust.purpose) || !time(trust.trustedSigningTime) || !time(trust.trustedAt) ||
        trust.trustedSigningTime > trust.trustedAt || checkAuditRecordLimits(input).status !== "WITHIN_LIMITS") return reject("Invalid historical trust or input");
    const envelope = createImmutableSnapshot(input).value as unknown as HistoricalAuditSignature;
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) || Object.keys(envelope).sort().join(",") !== "proof,statement") return reject("Invalid signature envelope");
    const s = envelope.statement;
    if (!s || typeof s !== "object" || Array.isArray(s) || Object.keys(s).sort().join(",") !== "data,keyId,purpose,registryId,schema,signedAt" ||
        s.schema !== HISTORICAL_AUDIT_SIGNATURE_SCHEMA || s.registryId !== trust.registryId ||
        s.purpose !== trust.purpose || s.signedAt !== trust.trustedSigningTime ||
        typeof s.keyId !== "string" || !/^[a-f0-9]{64}$/.test(s.keyId)) return reject("Signature context mismatch");
    const anchored = restoreAnchoredAuditKeyRegistry(registry,anchor,trust);
    if (anchored.status !== "VERIFIED") return reject(anchored.reason);
    if (anchored.checkpoint.timestamp < s.signedAt) return reject("Registry checkpoint predates signing time");
    const restored = restoreAuditKeyRegistryState(anchored.snapshot,trust.expectedStateDigest);
    if (restored.status !== "RESTORED") return reject(restored.reason);
    const resolved = restored.registry.resolveHistorical(s.keyId,s.purpose,s.signedAt);
    if (resolved.status !== "AUTHORIZED") return reject(resolved.reason);
    if (!envelope.proof || envelope.proof.payload !== canonicalize(s) ||
        !verifyAudit(envelope.proof,resolved.entry.publicKey)) return reject("Invalid historical signature");
    return Object.freeze({status:"VERIFIED" as const,statement:s,registryHead:anchored.checkpoint.head});
  } catch { return reject("Historical signature verification failed"); }
}
