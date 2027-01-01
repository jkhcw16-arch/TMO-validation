import { digest } from "./canonical.js";
export interface EpistemicObligation { readonly id: string; readonly scope: string; readonly requirement: string; readonly openedAt: number; readonly lastObservedAt: number; }
export function carryEpistemicObligations(previous: readonly EpistemicObligation[], scope: string, at: number, unresolved: readonly string[]): readonly EpistemicObligation[] {
  if (!scope.trim() || !Number.isFinite(at) || previous.some(o=>o.scope!==scope || !Number.isFinite(o.openedAt) || !Number.isFinite(o.lastObservedAt) || o.openedAt>o.lastObservedAt || o.lastObservedAt>at || o.id!==digest({scope,requirement:o.requirement}))) throw new TypeError("Invalid obligation history");
  const next = new Map<string,EpistemicObligation>();
  for (const o of previous) { if(next.has(o.id)) throw new TypeError("Duplicate obligation"); next.set(o.id,{...o}); }
  for (const requirement of unresolved) {
    if (!requirement.trim()) throw new TypeError("Invalid requirement");
    const id=digest({scope,requirement}), old=next.get(id);
    next.set(id,{id,scope,requirement,openedAt:old?.openedAt??at,lastObservedAt:at});
  }
  return [...next.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
}
