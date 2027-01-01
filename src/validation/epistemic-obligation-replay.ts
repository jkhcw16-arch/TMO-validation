import type { KeyObject } from "node:crypto";
import { verifyLineage } from "./audit-lineage.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
import { carryEpistemicObligations, type EpistemicObligation } from "./epistemic-obligations.js";
export function replayEpistemicObligations(records: readonly SignedAudit[], chainId: string, key: KeyObject, expectedHead: string, scope: string): {status:"VERIFIED"; obligations: readonly EpistemicObligation[]} | {status:"INDETERMINATE"} {
  try {
    if (!scope.trim() || !verifyLineage(records,chainId,key,expectedHead)) return {status:"INDETERMINATE"};
    let obligations: readonly EpistemicObligation[] = [];
    let last = -Infinity;
    for (const record of records) {
      const a = authenticateAuditPayload(record,key);
      const d = (a?.payload as {data?: unknown} | undefined)?.data as Record<string,unknown> | undefined;
      if (!d || d.kind !== "epistemic-observation-v1" || d.scope !== scope || typeof d.at !== "number" || !Number.isFinite(d.at) || d.at < last || !Array.isArray(d.unresolved) || !d.unresolved.every(x=>typeof x==="string" && x.trim())) return {status:"INDETERMINATE"};
      obligations = carryEpistemicObligations(obligations,scope,d.at,d.unresolved);
      last=d.at;
    }
    return {status:"VERIFIED",obligations};
  } catch { return {status:"INDETERMINATE"}; }
}
