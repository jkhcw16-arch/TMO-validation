import type { AuditRuntimeTrust, AuthenticatedHistoryEntry } from "./audit-runtime.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
import { checkAuditRecordLimits, type AuditRuntimeLimits } from "./audit-runtime-limits.js";
import { SIGNED_SNAPSHOT_SCHEMA } from "./signed-snapshot-audit.js";
import { verifyFrozenSnapshot, type ImmutableSnapshot } from "./immutable-snapshot.js";
import { digest } from "./canonical.js";

function freezeParsedJson(value: unknown): void {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) freezeParsedJson(child);
    Object.freeze(value);
  }
}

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

    // The envelope itself came from our own JSON.parse. Authenticate and
    // parse its exact signed payload in one operation, retaining the decoded
    // resource-budget check before signature/canonicalization work.
    const authenticated = authenticateAuditPayload(nested, trust.snapshotKey, limits);
    if (authenticated === null) return null;
    const nestedPayload = authenticated.payload;

    if (
      nestedPayload === null ||
      typeof nestedPayload !== "object" ||
      Array.isArray(nestedPayload) ||
      Object.keys(nestedPayload).sort().join(",") !== "schema,snapshot"
    ) return null;
    const decoded = nestedPayload as { schema: unknown; snapshot: unknown };
    if (decoded.schema !== SIGNED_SNAPSHOT_SCHEMA ||
        !withinRecordLimits(decoded.snapshot, limits)) return null;

    // This is fresh, bounded JSON from the authenticated nested string, not
    // a caller-owned object. Freeze that detached tree in place. Independently
    // verify the exact snapshot shape, its canonical digest and deep freezing,
    // rather than reconstructing and re-hashing multiple equivalent copies.
    freezeParsedJson(decoded.snapshot);
    if (!verifyFrozenSnapshot(decoded.snapshot)) return null;
    const frozen = decoded.snapshot as ImmutableSnapshot;
    const snapshot = Object.freeze({ value: frozen.value, digest: frozen.digest });

    return Object.freeze({
      sequence,
      recordDigest: digest(record),
      snapshot
    });
  } catch {
    return null;
  }
}
