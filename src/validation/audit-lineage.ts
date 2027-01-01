import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { signAudit, authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";

export function appendAudit(chainId: string, sequence: number, previous: SignedAudit | null, data: unknown, key: KeyObject): SignedAudit {
  if (!chainId || !Number.isSafeInteger(sequence) || sequence < 0 || (sequence === 0) !== (previous === null)) throw new TypeError("Invalid lineage position");
  return signAudit({ chainId, sequence, previous: previous === null ? null : digest(previous), data }, key);
}

export function verifyLineage(records: readonly SignedAudit[], chainId: string, key: KeyObject, expectedHead: string): boolean {
  try {
    if (!chainId || !records.length || !/^[a-f0-9]{64}$/.test(expectedHead)) return false;
    // A trusted terminal mismatch can reject immediately; a match never bypasses authentication.
    if (digest(records[records.length - 1]) !== expectedHead) return false;
    let previous: string | null = null;
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      if (!record) return false;
      const authenticated = authenticateAuditPayload(record, key);
      if (authenticated === null) return false;
      const payload = authenticated.payload as Record<string, unknown> | null;
      if (!payload || Object.keys(payload).sort().join(",") !== "chainId,data,previous,sequence" ||
          payload.chainId !== chainId || payload.sequence !== i || payload.previous !== previous) return false;
      previous = digest(record);
    }
    return previous === expectedHead;
  } catch { return false; }
}
