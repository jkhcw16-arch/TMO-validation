import type { AuditRuntimeTrust, AuthenticatedHistoryEntry } from "./audit-runtime.js";
import type { SignedAudit } from "./signed-audit.js";
import { checkAuditRecordLimits, type AuditRuntimeLimits } from "./audit-runtime-limits.js";
import { restoreSignedSnapshot } from "./signed-snapshot-audit.js";
import { verifyFrozenSnapshot } from "./immutable-snapshot.js";
import { digest } from "./canonical.js";

function withinRecordLimits(
  input: unknown,
  limits: AuditRuntimeLimits
): boolean {
  return (
    checkAuditRecordLimits(
      input,
      limits
    ).status === "WITHIN_LIMITS"
  );
}

/**
 * Reconstruct one nested signed snapshot after its enclosing lineage has been
 * authenticated. This does not verify the outer lineage or a trusted head.
 * Internal shared verifier; not exported by the package barrel.
 */
export function reconstructAuditEntry(
  record: SignedAudit,
  sequence: number,
  trust: Pick<AuditRuntimeTrust, "chainId" | "snapshotKey">,
  limits: AuditRuntimeLimits
): AuthenticatedHistoryEntry | null {
  try {
    if (
      !withinRecordLimits(record, limits) ||
      typeof record.payload !== "string"
    ) {
      return null;
    }

    const payload = JSON.parse(record.payload);

    if (
      !withinRecordLimits(payload, limits) ||
      payload === null ||
      typeof payload !== "object" ||
      Array.isArray(payload) ||
      payload.chainId !== trust.chainId ||
      payload.sequence !== sequence
    ) {
      return null;
    }

    const nested = payload.data;

    if (
      !withinRecordLimits(nested, limits) ||
      nested === null ||
      typeof nested !== "object" ||
      Array.isArray(nested) ||
      typeof nested.payload !== "string"
    ) {
      return null;
    }

    const nestedPayload = JSON.parse(
      nested.payload
    );

    if (
      !withinRecordLimits(
        nestedPayload,
        limits
      )
    ) {
      return null;
    }

    const snapshot = restoreSignedSnapshot(
      nested,
      trust.snapshotKey
    );

    if (
      snapshot === null ||
      !withinRecordLimits(
        snapshot,
        limits
      ) ||
      !verifyFrozenSnapshot(snapshot)
    ) {
      return null;
    }

    return Object.freeze({
      sequence,
      recordDigest: digest(record),
      snapshot
    });
  } catch {
    return null;
  }
}
