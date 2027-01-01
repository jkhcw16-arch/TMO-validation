import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { authenticateAuditPayload } from "./signed-audit.js";
import type { EpistemicObligation } from "./epistemic-obligations.js";
export function evaluateEpistemicResources(o: EpistemicObligation, at: number, assignment: unknown, deliveries: readonly unknown[], authority: KeyObject, verifier: KeyObject) {
  const reject={status:"INDETERMINATE" as const};
  try {
    if (!Number.isFinite(at)||!Number.isFinite(o.openedAt)||!Number.isFinite(o.lastObservedAt)||o.openedAt>o.lastObservedAt||o.lastObservedAt>at||o.id!==digest({scope:o.scope,requirement:o.requirement})) return reject;
    if ([authority,verifier].some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||authority.export({type:"spki",format:"der"}).equals(verifier.export({type:"spki",format:"der"}))) return reject;
    const p=authenticateAuditPayload(assignment,authority)?.payload as Record<string,unknown>|undefined;
    if(p?.kind!=="resource-assignment-v1"||p.obligationDigest!==digest(o)||typeof p.responsible!=="string"||!p.responsible.trim()||typeof p.unit!=="string"||!p.unit.trim()||typeof p.required!=="number"||!Number.isSafeInteger(p.required)||p.required<=0||typeof p.at!=="number"||!Number.isFinite(p.at)||p.at<o.openedAt||p.at>at) return reject;
    let delivered=0; const seen=new Set<string>();
    for(const record of deliveries){
      const d=authenticateAuditPayload(record,verifier)?.payload as Record<string,unknown>|undefined;
      if(d?.kind!=="resource-delivery-v1"||d.assignmentDigest!==digest(assignment)||d.unit!==p.unit||typeof d.deliveryId!=="string"||!d.deliveryId.trim()||seen.has(d.deliveryId)||typeof d.quantity!=="number"||!Number.isSafeInteger(d.quantity)||d.quantity<=0||typeof d.at!=="number"||!Number.isFinite(d.at)||d.at<p.at||d.at>at) return reject;
      seen.add(d.deliveryId); delivered+=d.quantity; if(!Number.isSafeInteger(delivered)) return reject;
    }
    return {status:"ACCOUNTED" as const,responsible:p.responsible,unit:p.unit,required:p.required,delivered,credited:Math.min(delivered,p.required),residual:Math.max(0,p.required-delivered),surplus:Math.max(0,delivered-p.required)};
  } catch {return reject;}
}
