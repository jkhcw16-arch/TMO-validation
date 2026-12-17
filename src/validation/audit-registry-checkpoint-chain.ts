import type { KeyObject } from "node:crypto";
import { verifyRegistryCheckpoint, type SignedRegistryCheckpoint } from "./audit-registry-checkpoint.js";
import { checkAuditHistoryLimits, checkAuditChainId } from "./audit-runtime-limits.js";
import { createImmutableSnapshot } from "./immutable-snapshot.js";

export interface RegistryCheckpointChainTrust {
  readonly registryId: string;
  readonly authorityPublicKey: KeyObject;
  readonly expectedHead: string;
  readonly expectedRevision: number;
  readonly expectedStateDigest: string;
  readonly trustedAt: number;
}
export type RegistryCheckpointChainResult =
  | { readonly status: "VERIFIED"; readonly head: string; readonly revision: number; readonly stateDigest: string; readonly timestamp: number }
  | { readonly status: "REJECTED"; readonly reason: string };

function reject(reason: string): RegistryCheckpointChainResult {
  return Object.freeze({ status: "REJECTED" as const, reason });
}
function hex(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
export function verifyRegistryCheckpointChain(
  input: unknown, trust: RegistryCheckpointChainTrust
): RegistryCheckpointChainResult {
  try {
    if (checkAuditChainId(trust.registryId).status !== "WITHIN_LIMITS" ||
        !hex(trust.expectedHead) || !hex(trust.expectedStateDigest) ||
        !integer(trust.expectedRevision) || !integer(trust.trustedAt) ||
        trust.authorityPublicKey.type !== "public" ||
        trust.authorityPublicKey.asymmetricKeyType !== "ed25519") return reject("Invalid chain trust");
    if (!Array.isArray(input) || checkAuditHistoryLimits(input).status !== "WITHIN_LIMITS") return reject("Invalid checkpoint history");
    const records = createImmutableSnapshot(input).value as unknown as readonly SignedRegistryCheckpoint[];
    if (records.length === 0 || records.length - 1 !== trust.expectedRevision) return reject("Checkpoint revision mismatch");
    let previous: string | null = null;
    let timestamp = -1;
    let stateDigest: string | null = null;
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      if (!record || !record.statement) return reject("Missing checkpoint");
      const s = record.statement;
      if (!integer(s.timestamp) || s.timestamp < timestamp || s.timestamp > trust.trustedAt) return reject("Checkpoint chronology mismatch");
      const result = verifyRegistryCheckpoint(record, {
        registryId: trust.registryId, revision: i, stateDigest: s.stateDigest,
        previousCheckpointDigest: previous, trustedAt: s.timestamp,
        authorityPublicKey: trust.authorityPublicKey
      });
      if (result.status !== "VERIFIED") return reject(result.reason);
      if (stateDigest === result.statement.stateDigest) return reject("Unchanged registry state");
      previous = result.checkpointDigest;
      timestamp = result.statement.timestamp;
      stateDigest = result.statement.stateDigest;
    }
    if (previous !== trust.expectedHead || stateDigest !== trust.expectedStateDigest) return reject("Trusted checkpoint head mismatch");
    return Object.freeze({ status: "VERIFIED" as const, head: previous, revision: trust.expectedRevision, stateDigest, timestamp });
  } catch {
    return reject("Checkpoint chain verification failed");
  }
}
