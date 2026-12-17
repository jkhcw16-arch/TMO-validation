import type { SqliteAuditRegistryAnchor, RegistryAnchorHead } from "./sqlite-audit-registry-anchor.js";
import type { SqliteAuditKeyRegistry } from "./sqlite-audit-key-registry.js";
import { captureAuditKeyRegistryState, type AuditKeyRegistrySnapshot } from "./audit-key-registry-state.js";
import { checkAuditChainId } from "./audit-runtime-limits.js";

export interface AnchoredRegistryTrust {
  readonly registryId: string;
  readonly expectedHead: string;
  readonly expectedRevision: number;
  readonly expectedStateDigest: string;
  readonly trustedAt: number;
}
export type AnchoredRegistryResult =
  | { readonly status: "VERIFIED"; readonly checkpoint: RegistryAnchorHead; readonly snapshot: AuditKeyRegistrySnapshot }
  | { readonly status: "UNVERIFIED"; readonly reason: string };

function denied(reason: string): AnchoredRegistryResult {
  return Object.freeze({ status: "UNVERIFIED" as const, reason });
}
function hex(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
export function restoreAnchoredAuditKeyRegistry(
  registry: SqliteAuditKeyRegistry,
  anchor: SqliteAuditRegistryAnchor,
  trust: AnchoredRegistryTrust
): AnchoredRegistryResult {
  try {
    const { registryId, expectedHead, expectedRevision, expectedStateDigest, trustedAt } = trust;
    if (typeof registryId !== "string" || checkAuditChainId(registryId).status !== "WITHIN_LIMITS" ||
        !hex(expectedHead) || !hex(expectedStateDigest) || !integer(expectedRevision) ||
        !integer(trustedAt)) return denied("Invalid independent trust reference");
    const matches = (head: RegistryAnchorHead | null): head is RegistryAnchorHead =>
      head !== null && head.head === expectedHead && head.revision === expectedRevision &&
      head.stateDigest === expectedStateDigest && integer(head.timestamp) && head.timestamp <= trustedAt;
    const before = anchor.read(registryId, trustedAt);
    if (!matches(before)) return denied("Missing or divergent trusted anchor");
    const restored = registry.restore(registryId, expectedRevision, expectedStateDigest);
    if (restored.status !== "VERIFIED" || restored.revision !== expectedRevision ||
        restored.digest !== expectedStateDigest) return denied("Registry reconstruction failed");
    const snapshot = captureAuditKeyRegistryState(restored.registry);
    if (snapshot.digest !== expectedStateDigest) return denied("Reconstructed registry digest mismatch");
    const local = registry.readCheckpoint(registryId);
    if (!local || local.revision !== expectedRevision || local.digest !== expectedStateDigest)
      return denied("Registry checkpoint changed");
    const after = anchor.read(registryId, trustedAt);
    if (!matches(after) || after.timestamp !== before.timestamp) return denied("Anchor changed during reconstruction");
    return Object.freeze({ status: "VERIFIED" as const, checkpoint: Object.freeze({...after}), snapshot });
  } catch {
    return denied("Anchored registry reconstruction failed");
  }
}
