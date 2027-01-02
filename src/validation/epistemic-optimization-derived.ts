import type {KeyObject} from "node:crypto";
import {digest} from "./canonical.js";
import {authenticateAuditPayload,type SignedAudit} from "./signed-audit.js";
import {replayDynamicGovernance} from "./epistemic-governance.js";
import {evaluateCapacityRestoration} from "./epistemic-capacity.js";
import {optimizeProtectiveResources,type ProtectiveDomain} from "./epistemic-optimization.js";
type Context={scope:string;chainId:string;head:string;at:number};
type Evidence={prime:number;unit:string;policy:unknown;risk:unknown;before:unknown;after:unknown};
export function evaluateDerivedOptimization(records:readonly SignedAudit[],context:Context,policy:unknown,supply:unknown,evidence:readonly Evidence[],keys:{audit:KeyObject;authority:KeyObject;delivery:KeyObject;allocationPolicy:KeyObject;supply:KeyObject;riskPolicy:KeyObject;risk:KeyObject;capacity:KeyObject}){
 const reject={status:"INDETERMINATE" as const};
 try{
 const ks=Object.values(keys);
 if(ks.length!==8||ks.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(ks.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==8)return reject;
 const g=replayDynamicGovernance(records,context.chainId,context.head,context.scope,context.at,keys.audit,keys.authority,keys.delivery);
 if(g.status!=="VERIFIED")return reject;
 const p=authenticateAuditPayload(policy,keys.allocationPolicy)?.payload as Record<string,unknown>|undefined;
 const s=authenticateAuditPayload(supply,keys.supply)?.payload as Record<string,unknown>|undefined;
 const cd=digest(context),pd=digest(policy);
 if(!p||!s||p.kind!=="allocation-policy-v1"||s.kind!=="allocation-supply-v1"||p.contextDigest!==cd||s.contextDigest!==cd||s.policyDigest!==pd||typeof p.issuedAt!=="number"||typeof s.issuedAt!=="number"||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(s.issuedAt)||p.issuedAt>s.issuedAt||s.issuedAt>context.at||typeof p.budget!=="number")return reject;
 if(!Array.isArray(p.domains)||!Array.isArray(s.domains)||[p.domains,s.domains,evidence].some(a=>a.length!==g.domains.length))return reject;
 const ds:ProtectiveDomain[]=[];
 const provenance=[];
 for(const d of g.domains){
 const select=(a:unknown[])=>a.filter((x):x is Record<string,unknown>=>!!x&&typeof x==="object"&&(x as Record<string,unknown>).prime===d.prime);
 const pp=select(p.domains),ss=select(s.domains),ee=evidence.filter(x=>x.prime===d.prime);
 if(pp.length!==1||ss.length!==1||ee.length!==1)return reject;
 const a=pp[0],b=ss[0],e=ee[0];
 if(!a||!b||!e||a.unit!==d.unit||b.unit!==d.unit||e.unit!==d.unit||typeof a.minimum!=="number"||typeof a.weight!=="number"||typeof b.cost!=="number"||typeof b.availableLower!=="number")return reject;
 const z=evaluateCapacityRestoration(records,context.chainId,context.head,{scope:context.scope,prime:d.prime,unit:d.unit,at:context.at},keys.audit,keys.authority,keys.delivery,keys.riskPolicy,keys.risk,keys.capacity,e.policy,e.risk,e.before,e.after);
 if(z.status!=="REASSESSED")return reject;
 ds.push({prime:d.prime,unit:d.unit,required:z.prospectiveRequirement.upper,available:b.availableLower,minimum:a.minimum,cost:b.cost,weight:a.weight,historicalBurden:d.burden,historicalObligation:d.residual});
 provenance.push({prime:d.prime,requirement:z.prospectiveRequirement,evidenceDigest:digest(e),reassessmentDigest:digest(z)});
 }
 return {...optimizeProtectiveResources(ds,p.budget),context,policyDigest:pd,supplyDigest:digest(supply),governanceDigest:digest(g),provenance,authorization:"NOT_ESTABLISHED" as const,dischargeAuthorized:false};
 }catch{return reject;}
}
