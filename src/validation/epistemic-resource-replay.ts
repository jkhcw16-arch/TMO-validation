import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { verifyLineage } from "./audit-lineage.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
import { evaluateTemporalResourceDeficit } from "./epistemic-resource-time.js";
import { verifyEpistemicDischarge } from "./epistemic-discharge.js";
import type { EpistemicObligation } from "./epistemic-obligations.js";
export function replayEpistemicResources(o: EpistemicObligation, at:number, records:readonly SignedAudit[], chainId:string, head:string, audit:KeyObject, authority:KeyObject, verifier:KeyObject) {
 const reject={status:"INDETERMINATE" as const};
 try {
  const keys=[audit,authority,verifier].map(k=>k.export({type:"spki",format:"der"}).toString("hex"));
  if(new Set(keys).size!==3||!Number.isFinite(at)||!verifyLineage(records,chainId,audit,head)) return reject;
  let assignment:unknown; const deliveries:unknown[]=[]; let last=o.openedAt; let closedAt:number|undefined;
  for(const record of records){
   const d=(authenticateAuditPayload(record,audit)?.payload as {data?:Record<string,unknown>}|undefined)?.data;
   if(!d||d.obligationDigest!==digest(o)||typeof d.at!=="number"||!Number.isFinite(d.at)||d.at<last||d.at>at||closedAt!==undefined) return reject;
   if(d.kind==="resource-assigned-v1"&&assignment===undefined){
    const p=authenticateAuditPayload(d.assignment,authority)?.payload as {at?:number}|undefined;
    if(p?.at!==d.at) return reject; assignment=d.assignment;
   }else if(d.kind==="resource-delivered-v1"&&assignment!==undefined){
    const p=authenticateAuditPayload(d.delivery,verifier)?.payload as {at?:number}|undefined;
    if(p?.at!==d.at) return reject; deliveries.push(d.delivery);
   }else if(d.kind==="resource-closed-v1"&&assignment!==undefined){
    const z=evaluateTemporalResourceDeficit(o,d.at,assignment,deliveries,authority,verifier);
    if(z.status!=="ACCOUNTED"||z.residual!==0) return reject;
    const proof=verifyEpistemicDischarge(o,d.at,d.evidence,d.approval,verifier,authority);
    const e=authenticateAuditPayload(d.evidence,verifier)?.payload as {proofDigest?:string}|undefined;
    if(proof.status!=="RESOLUTION_ATTESTED"||e?.proofDigest!==digest({assignment,deliveries,accounting:z})) return reject;
    closedAt=d.at;
   }else return reject;
   last=d.at;
  }
  const accounting=evaluateTemporalResourceDeficit(o,closedAt??at,assignment,deliveries,authority,verifier);
  if(accounting.status!=="ACCOUNTED") return reject;
  return {status:"VERIFIED" as const,accounting,closedAt:closedAt??null,head};
 }catch{return reject;}
}
