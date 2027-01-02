import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { authenticateAuditPayload } from "./signed-audit.js";
import { replayDynamicGovernance } from "./epistemic-governance.js";
import type { SignedAudit } from "./signed-audit.js";
export function evaluateComplementaryRoles(records:readonly SignedAudit[],chainId:string,head:string,scope:string,at:number,audit:KeyObject,authority:KeyObject,verifier:KeyObject,allocation:unknown,direction:-1|1){
 const reject={status:"INDETERMINATE" as const};
 try{
  if(direction!==-1&&direction!==1)return reject;
  const g=replayDynamicGovernance(records,chainId,head,scope,at,audit,authority,verifier);
  if(g.status!=="VERIFIED")return reject;
  const p=authenticateAuditPayload(allocation,authority)?.payload as Record<string,unknown>|undefined;
  if(!p||p.kind!=="complementary-roles-v1"||p.governanceDigest!==digest(g)||p.scope!==scope||p.chainId!==chainId||p.at!==at||typeof p.individual!=="string"||!p.individual.trim()||!Array.isArray(p.domains)||p.domains.length!==g.domains.length)return reject;
  const domains=[];
  for(const s of g.domains){
   const matches=p.domains.filter((d:Record<string,unknown>)=>d?.prime===s.prime);
   if(matches.length!==1)return reject;
   const d=matches[0];
   if(d.unit!==s.unit||d.protector!==s.responsible||p.individual===s.responsible||!Number.isSafeInteger(d.individualDuty)||d.individualDuty<0||!Number.isSafeInteger(d.protectiveDuty)||d.protectiveDuty<0||d.individualDuty+d.protectiveDuty!==s.residual)return reject;
   const individual={party:p.individual,duty:d.individualDuty,kind:"individual" as const};
   const protective={party:s.responsible,duty:d.protectiveDuty,kind:"protective" as const};
   domains.push({prime:s.prime,unit:s.unit,omega:s.residual,burden:s.burden,individual,protective,left:direction===-1?individual:protective,right:direction===-1?protective:individual});
  }
  return {status:"VERIFIED" as const,scope,head,at,direction,domains,allocationDigest:digest(allocation)};
 }catch{return reject;}
}
