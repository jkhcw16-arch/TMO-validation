import type { KeyObject } from "node:crypto";
import { evaluateEpistemicCorroboration, type EpistemicContext } from "./epistemic-authorization.js";
import { boundedGaussianSupport, type CorrelationBounds } from "./epistemic-correlation.js";
export function evaluateEpistemicDecision(records: readonly unknown[], key: KeyObject, context: EpistemicContext, model: { readonly sum: number; readonly count: number; readonly bounds?: CorrelationBounds; readonly threshold?: number }) {
  const corroboration = evaluateEpistemicCorroboration(records,key,context);
  const confidence = boundedGaussianSupport(model.sum,model.count,model.bounds,model.threshold);
  const unresolved: string[] = [];
  if (corroboration.status !== "SUPPORTED") unresolved.push("AUTHENTICATED_CORROBORATION");
  if (confidence.status !== "SUPPORTED") unresolved.push("BOUNDED_MODEL_SUPPORT");
  if (model.count !== corroboration.origins) unresolved.push("MODEL_POPULATION_ALIGNMENT");
  // Aggregate scores are not yet authenticated or derived from the evidence.
  unresolved.push("AUTHENTICATED_MODEL_BINDING");
  return { status: "INDETERMINATE" as const, corroboration, confidence, unresolved };
}

import { authenticateAuditPayload } from "./signed-audit.js";
import { digest } from "./canonical.js";
export function deriveEpistemicScores(records: readonly unknown[], key: KeyObject, context: EpistemicContext) {
  const scores = new Map<string, number>();
  let conflict = false;
  for (const record of records) {
    const a = authenticateAuditPayload(record,key);
    if (!a || !a.payload || typeof a.payload !== "object") continue;
    const p = a.payload as Record<string,unknown>;
    if (p.matter !== context.matter || p.claim !== context.claim || typeof p.availableAt !== "number" || !Number.isFinite(p.availableAt) || p.availableAt > context.at || typeof p.origin !== "string" || !p.origin.trim()) continue;
    if (p.support !== true || typeof p.score !== "number" || !Number.isFinite(p.score) || Math.abs(p.score)>10) { conflict=true; continue; }
    if (scores.has(p.origin) && scores.get(p.origin)!==p.score) conflict=true;
    scores.set(p.origin,p.score);
  }
  const entries = [...scores.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0);
  return { status: conflict || !entries.length ? "INDETERMINATE" as const : "DERIVED" as const, count: entries.length, sum: entries.reduce((s,[,v])=>s+v,0), populationDigest: conflict ? null : digest({context,entries}) };
}

export function evaluateAttestedEpistemicModel(records: readonly unknown[], evidenceKey: KeyObject, modelKey: KeyObject, context: EpistemicContext, attestation: unknown, threshold = .95) {
  const derived = deriveEpistemicScores(records,evidenceKey,context);
  const corroboration = evaluateEpistemicCorroboration(records,evidenceKey,context);
  const a = authenticateAuditPayload(attestation,modelKey);
  const p = a?.payload as Record<string,unknown> | undefined;
  const bound = derived.status === "DERIVED" && p?.kind === "gaussian-equicorrelation-v1" && p.populationDigest === derived.populationDigest && p.contextDigest === digest(context) && typeof p.issuedAt === "number" && Number.isFinite(p.issuedAt) && p.issuedAt <= context.at;
  const bounds = bound ? p?.bounds as CorrelationBounds | undefined : undefined;
  const confidence = boundedGaussianSupport(derived.sum,derived.count,bounds,threshold);
  const unresolved: string[] = [];
  if (!bound) unresolved.push("AUTHENTICATED_MODEL_BINDING");
  if (corroboration.status !== "SUPPORTED" || corroboration.origins !== derived.count) unresolved.push("AUTHENTICATED_CORROBORATION");
  if (confidence.status !== "SUPPORTED") unresolved.push("BOUNDED_MODEL_SUPPORT");
  return {status: unresolved.length ? "INDETERMINATE" as const : "SUPPORTED" as const, derived, corroboration, confidence, unresolved};
}
