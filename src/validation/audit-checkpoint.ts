import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { verifyLineage } from "./audit-lineage.js";
import type { SignedAudit } from "./signed-audit.js";

export interface AuditCheckpoint {
  readonly length: number;
  readonly head: string;
}
export interface CheckpointStore {
  read(chainId: string): Promise<AuditCheckpoint | null>;
  compareAndSet(chainId: string, expected: AuditCheckpoint | null, next: AuditCheckpoint): Promise<boolean>;
}

// Store must be trusted, durable and provide atomic value-based compare-and-set.
export async function advanceCheckpoint(records: readonly SignedAudit[], chainId: string, key: KeyObject, expectedHead: string, store: CheckpointStore): Promise<boolean> {
  try {
    const snapshot = JSON.parse(JSON.stringify(records)) as SignedAudit[];
    if (!verifyLineage(snapshot, chainId, key, expectedHead)) return false;
    const current = await store.read(chainId);
    if (current !== null) {
      if (!Number.isSafeInteger(current.length) || current.length < 1 || current.length >= snapshot.length) return false;
      const prior = snapshot[current.length - 1];
      if (!prior || digest(prior) !== current.head) return false;
    }
    return await store.compareAndSet(chainId, current, { length: snapshot.length, head: expectedHead });
  } catch { return false; }
}
