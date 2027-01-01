import type { KeyObject } from "node:crypto";
import { authenticateAuditPayload } from "./signed-audit.js";
import { evaluateEpistemicResources } from "./epistemic-resources.js";
import type { EpistemicObligation } from "./epistemic-obligations.js";
export function evaluateTemporalResourceDeficit(o: EpistemicObligation, at: number, assignment: unknown, deliveries: readonly unknown[], authority: KeyObject, verifier: KeyObject) {
  const reject={status:"INDETERMINATE" as const};
  try {
    const base=evaluateEpistemicResources(o,at,assignment,deliveries,authority,verifier);
    if(base.status!=="ACCOUNTED") return reject;
    const p=authenticateAuditPayload(assignment,authority)?.payload as {at:number};
    const events=deliveries.map(d=>authenticateAuditPayload(d,verifier)?.payload as {at:number;quantity:number}).sort((a,b)=>a.at-b.at);
    let last=o.openedAt, remaining=base.required, burden=0;
    for(const e of events){
      burden+=remaining*(e.at-last);
      remaining=Math.max(0,remaining-e.quantity);
      last=e.at;
    }
    burden+=remaining*(at-last);
    const preassignmentBurden=base.required*(p.at-o.openedAt);
    const postassignmentBurden=burden-preassignmentBurden;
    if(![burden,preassignmentBurden,postassignmentBurden].every(x=>Number.isFinite(x)&&x>=0)||remaining!==base.residual) return reject;
    return {...base,burden,preassignmentBurden,postassignmentBurden,elapsed:at-o.openedAt};
  } catch {return reject;}
}
