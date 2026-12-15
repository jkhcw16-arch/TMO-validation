import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { verifyLineage } from "./audit-lineage.js";
import type { SignedAudit } from "./signed-audit.js";
import type { CheckpointStore, AuditCheckpoint } from "./audit-checkpoint.js";

// The anchor reader must be independently trusted and resistant to rollback.
export interface AnchorReader {
  read(chainId: string): Promise<AuditCheckpoint | null>;
}
export async function verifyAnchoredCheckpoint(records: readonly SignedAudit[], chainId: string, key: KeyObject, local: CheckpointStore, anchor: AnchorReader): Promise<boolean> {
  try {
    const snapshot = JSON.parse(JSON.stringify(records)) as SignedAudit[];
    const trusted = await anchor.read(chainId);
    if (!trusted || !Number.isSafeInteger(trusted.length) || trusted.length < 1 || !/^[a-f0-9]{64}$/.test(trusted.head)) return false;
    const current = await local.read(chainId);
    if (!current || current.length !== trusted.length || current.head !== trusted.head || snapshot.length !== trusted.length) return false;
    const last = snapshot[snapshot.length - 1];
    return !!last && digest(last) === trusted.head && verifyLineage(snapshot, chainId, key, trusted.head);
  } catch { return false; }
}
