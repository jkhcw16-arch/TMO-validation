import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { verifyLineage } from "./audit-lineage.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
import { carryEpistemicObligations, type EpistemicObligation } from "./epistemic-obligations.js";
import { verifyEpistemicDischarge } from "./epistemic-discharge.js";
export function replayEpistemicLifecycle(records: readonly SignedAudit[], chainId: string, scope: string, head: string, auditKey: KeyObject, verifier: KeyObject, authority: KeyObject) {
  const reject={status:"INDETERMINATE" as const};
  try {
    if (!scope.trim() || !verifyLineage(records,chainId,auditKey,head)) return reject;
    let open: readonly EpistemicObligation[]=[];
    const resolved: {occurrence:string; obligation:EpistemicObligation; evidenceDigest:string; approvalDigest:string; at:number}[]=[];
    let last=-Infinity;
    for(const record of records){
      const d=(authenticateAuditPayload(record,auditKey)?.payload as {data?:Record<string,unknown>}|undefined)?.data;
      if(!d || d.scope!==scope || typeof d.at!=="number" || !Number.isFinite(d.at) || d.at<=last) return reject;
      if(d.kind==="epistemic-observation-v1"){
        if(!Array.isArray(d.unresolved)||!d.unresolved.every(x=>typeof x==="string"&&x.trim())) return reject;
        open=carryEpistemicObligations(open,scope,d.at,d.unresolved);
      } else if(d.kind==="epistemic-discharge-event-v1"){
        const o=open.find(x=>x.id===d.obligationId);
        if(!o) return reject;
        const result=verifyEpistemicDischarge(o,d.at,d.evidence,d.approval,verifier,authority);
        if(result.status!=="RESOLUTION_ATTESTED") return reject;
        resolved.push({occurrence:digest({id:o.id,openedAt:o.openedAt}),obligation:o,evidenceDigest:result.evidenceDigest,approvalDigest:result.approvalDigest,at:d.at});
        open=open.filter(x=>x.id!==o.id);
      } else return reject;
      last=d.at;
    }
    return {status:"VERIFIED" as const,open,resolved};
  } catch {return reject;}
}
