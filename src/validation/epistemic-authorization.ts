import type { KeyObject } from "node:crypto";
import { authenticateAuditPayload } from "./signed-audit.js";
export interface EpistemicContext { readonly matter: string; readonly claim: string; readonly at: number; readonly minimumOrigins: number; }
export function evaluateEpistemicCorroboration(records: readonly unknown[], key: KeyObject, context: EpistemicContext): { status: "SUPPORTED" | "INDETERMINATE"; origins: number } {
  const insufficient = { status: "INDETERMINATE" as const, origins: 0 };
  if (!context.matter || !context.claim || !Number.isFinite(context.at) || !Number.isSafeInteger(context.minimumOrigins) || context.minimumOrigins < 1) return insufficient;
  const origins = new Set<string>();
  for (const record of records) {
    const a = authenticateAuditPayload(record, key);
    if (!a || !a.payload || typeof a.payload !== "object") continue;
    const p = a.payload as Record<string, unknown>;
    if (p.matter !== context.matter || p.claim !== context.claim || typeof p.origin !== "string" || !p.origin.trim() || typeof p.availableAt !== "number" || !Number.isFinite(p.availableAt) || p.availableAt > context.at) continue;
    if (p.support !== true) return insufficient;
    origins.add(p.origin);
  }
  return { status: origins.size >= context.minimumOrigins ? "SUPPORTED" : "INDETERMINATE", origins: origins.size };
}
