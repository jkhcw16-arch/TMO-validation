import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
import { replayDynamicGovernance } from "./epistemic-governance.js";
import { evaluateRiskResources } from "./epistemic-risk-resources.js";
export function evaluateCapacityRestoration(records:readonly SignedAudit[],chainId:string,head:string,context:{scope:string;prime:number;at:number;unit:string},audit:KeyObject,authority:KeyObject,deliveryVerifier:KeyObject,policyKey:KeyObject,riskKey:KeyObject,capacityKey:KeyObject,policy:unknown,risk:unknown,before:unknown,after:unknown){
 const reject={status:"INDETERMINATE" as const};
 try{
 const keys=[audit,authority,deliveryVerifier,policyKey,riskKey,capacityKey];
 if(new Set(keys.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==keys.length)return reject;
 const g=replayDynamicGovernance(records,chainId,head,context.scope,context.at,audit,authority,deliveryVerifier);
 if(g.status!=="VERIFIED")return reject;
 const d=g.domains.find(s=>s.prime===context.prime&&s.unit===context.unit);
 if(!d)return reject;
 const a=authenticateAuditPayload(before,capacityKey)?.payload as Record<string,unknown>|undefined;
 const z=authenticateAuditPayload(after,capacityKey)?.payload as Record<string,unknown>|undefined;
 if(!a||!z||typeof a.issuedAt!=="number"||typeof z.issuedAt!=="number"||z.issuedAt<=a.issuedAt||z.governanceDigest!==digest(g)||z.previousCapacityDigest!==digest(before))return reject;
 const prior=evaluateRiskResources(context,policy,risk,before,policyKey,riskKey,capacityKey);
 const next=evaluateRiskResources(context,policy,risk,after,policyKey,riskKey,capacityKey);
 if(prior.status!=="BOUNDED"||next.status!=="BOUNDED")return reject;
 const ac=a.capacity as {lower:number;upper:number},zc=z.capacity as {lower:number;upper:number};
 const change={lower:zc.lower-ac.upper,upper:zc.upper-ac.lower};
 if(!Number.isFinite(change.lower)||!Number.isFinite(change.upper))return reject;
 return {status:"REASSESSED" as const,context,head,capacityChange:change,previousRequirement:prior.requirement,prospectiveRequirement:next.requirement,historicalBurden:d.burden,outstandingHistoricalObligation:d.residual,verifiedDelivery:d.delivered,causalAttribution:"UNESTABLISHED" as const,dischargeAuthorized:false};
 }catch{return reject;}
}
