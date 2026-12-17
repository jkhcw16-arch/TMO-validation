import { createPublicKey, type KeyObject } from "node:crypto";
import { deriveAuditKeyId } from "./audit-key-registry.js";
import { canonicalize, digest } from "./canonical.js";
import { signAudit, verifyAudit, type SignedAudit } from "./signed-audit.js";
import { createImmutableSnapshot } from "./immutable-snapshot.js";
import { checkAuditChainId, checkAuditRecordLimits } from "./audit-runtime-limits.js";

export const AUDIT_REGISTRY_CHECKPOINT_SCHEMA = "TMO_AUDIT_REGISTRY_CHECKPOINT_V1" as const;
export interface RegistryCheckpointStatement {
  readonly schema: typeof AUDIT_REGISTRY_CHECKPOINT_SCHEMA;
  readonly registryId: string;
  readonly revision: number;
  readonly stateDigest: string;
  readonly previousCheckpointDigest: string | null;
  readonly timestamp: number;
  readonly authorityKeyId: string;
}
export interface SignedRegistryCheckpoint {
  readonly statement: RegistryCheckpointStatement;
  readonly proof: SignedAudit;
}
export interface RegistryCheckpointTrust {
  readonly registryId: string;
  readonly revision: number;
  readonly stateDigest: string;
  readonly previousCheckpointDigest: string | null;
  readonly trustedAt: number;
  readonly authorityPublicKey: KeyObject;
}
export type RegistryCheckpointResult =
  | { readonly status: "VERIFIED"; readonly checkpointDigest: string; readonly statement: RegistryCheckpointStatement }
  | { readonly status: "REJECTED"; readonly reason: string };

function hex(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function valid(input: unknown): input is RegistryCheckpointStatement {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  if (Object.keys(input).sort().join(",") !== "authorityKeyId,previousCheckpointDigest,registryId,revision,schema,stateDigest,timestamp") return false;
  const s = input as RegistryCheckpointStatement;
  return s.schema === AUDIT_REGISTRY_CHECKPOINT_SCHEMA &&
    typeof s.registryId === "string" && checkAuditChainId(s.registryId).status === "WITHIN_LIMITS" &&
    integer(s.revision) && hex(s.stateDigest) && integer(s.timestamp) && hex(s.authorityKeyId) &&
    (s.revision === 0 ? s.previousCheckpointDigest === null : hex(s.previousCheckpointDigest));
}
function reject(reason: string): RegistryCheckpointResult {
  return Object.freeze({ status: "REJECTED" as const, reason });
}
export function createRegistryCheckpoint(
  privateKey: KeyObject, registryId: string, revision: number, stateDigest: string,
  previousCheckpointDigest: string | null, timestamp: number
): SignedRegistryCheckpoint {
  if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") throw new TypeError("Ed25519 checkpoint private key required");
  const statement = Object.freeze({
    schema: AUDIT_REGISTRY_CHECKPOINT_SCHEMA, registryId, revision, stateDigest,
    previousCheckpointDigest, timestamp, authorityKeyId: deriveAuditKeyId(createPublicKey(privateKey))
  });
  if (!valid(statement)) throw new TypeError("Invalid checkpoint statement");
  return Object.freeze({ statement, proof: signAudit(statement, privateKey) });
}
export function verifyRegistryCheckpoint(input: unknown, trust: RegistryCheckpointTrust): RegistryCheckpointResult {
  try {
    if (checkAuditRecordLimits(input).status !== "WITHIN_LIMITS") return reject("Checkpoint resource limit");
    const envelope = createImmutableSnapshot(input).value as unknown as SignedRegistryCheckpoint;
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) ||
        Object.keys(envelope).sort().join(",") !== "proof,statement" || !valid(envelope.statement)) return reject("Invalid checkpoint envelope");
    const s = envelope.statement;
    const key = trust.authorityPublicKey;
    if (key.type !== "public" || key.asymmetricKeyType !== "ed25519" ||
        s.authorityKeyId !== deriveAuditKeyId(key)) return reject("Checkpoint authority mismatch");
    if (s.registryId !== trust.registryId || s.revision !== trust.revision ||
        s.stateDigest !== trust.stateDigest || s.previousCheckpointDigest !== trust.previousCheckpointDigest ||
        s.timestamp !== trust.trustedAt) return reject("Checkpoint trust reference mismatch");
    if (!envelope.proof || envelope.proof.payload !== canonicalize(s) ||
        !verifyAudit(envelope.proof, key)) return reject("Invalid checkpoint proof");
    return Object.freeze({ status: "VERIFIED" as const, checkpointDigest: digest(envelope), statement: s });
  } catch {
    return reject("Checkpoint verification failed");
  }
}
