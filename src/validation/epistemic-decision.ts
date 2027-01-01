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
