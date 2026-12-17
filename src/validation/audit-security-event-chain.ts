import type { KeyObject } from "node:crypto";
import { verifyAuditSecurityEvent, type SignedAuditSecurityEvent } from "./audit-security-event.js";
import { checkAuditChainId, checkAuditHistoryLimits } from "./audit-runtime-limits.js";
import { createImmutableSnapshot } from "./immutable-snapshot.js";

export interface SecurityEventChainTrust {
  readonly registryId: string;
  readonly authorityPublicKey: KeyObject;
  readonly expectedHead: string;
  readonly expectedSequence: number;
  readonly expectedRevision: number;
  readonly expectedStateDigest: string;
  readonly trustedAt: number;
}
export type SecurityEventChainResult =
  | { readonly status: "VERIFIED"; readonly head: string; readonly sequence: number; readonly revision: number; readonly stateDigest: string; readonly timestamp: number }
  | { readonly status: "REJECTED"; readonly reason: string };

function reject(reason: string): SecurityEventChainResult {
  return Object.freeze({status:"REJECTED" as const,reason});
}
function hex(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
export function verifyAuditSecurityEventChain(input: unknown, trust: SecurityEventChainTrust): SecurityEventChainResult {
  try {
    if (typeof trust.registryId !== "string" || checkAuditChainId(trust.registryId).status !== "WITHIN_LIMITS" ||
        !hex(trust.expectedHead) || !hex(trust.expectedStateDigest) ||
        !integer(trust.expectedSequence) || !integer(trust.expectedRevision) || !integer(trust.trustedAt) ||
        trust.authorityPublicKey.type !== "public" || trust.authorityPublicKey.asymmetricKeyType !== "ed25519")
      return reject("Invalid event chain trust");
    if (!Array.isArray(input) || checkAuditHistoryLimits(input).status !== "WITHIN_LIMITS")
      return reject("Invalid event history");
    const records = createImmutableSnapshot(input).value as unknown as readonly SignedAuditSecurityEvent[];
    if (!records.length || records.length - 1 !== trust.expectedSequence)
      return reject("Event sequence mismatch");
    let head: string | null = null;
    let revision: number | null = null;
    let stateDigest: string | null = null;
    let timestamp = -1;
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      if (!record || !record.statement) return reject("Missing event statement");
      const s = record.statement;
      if ((i === 0) !== (s.eventType === "REGISTRY_INITIALIZED"))
        return reject("Invalid genesis position");
      if (!integer(s.timestamp) || s.timestamp < timestamp || s.timestamp > trust.trustedAt)
        return reject("Event chronology mismatch");
      const result = verifyAuditSecurityEvent(record, {
        registryId: trust.registryId, sequence: i, eventType: s.eventType,
        previousEventDigest: head, previousRevision: revision,
        previousStateDigest: stateDigest, revision: s.revision,
        stateDigest: s.stateDigest, trustedAt: s.timestamp,
        authorityPublicKey: trust.authorityPublicKey
      });
      if (result.status !== "VERIFIED") return reject(result.reason);
      head = result.eventDigest;
      revision = result.statement.revision;
      stateDigest = result.statement.stateDigest;
      timestamp = result.statement.timestamp;
    }
    if (head !== trust.expectedHead || revision !== trust.expectedRevision ||
        stateDigest !== trust.expectedStateDigest)
      return reject("Independent event head mismatch");
    return Object.freeze({status:"VERIFIED" as const,head,sequence:trust.expectedSequence,revision,stateDigest,timestamp});
  } catch {
    return reject("Event chain verification failed");
  }
}
