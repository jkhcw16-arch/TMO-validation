import type {KeyObject} from "node:crypto";
import {digest} from "./canonical.js";
import {authenticateAuditPayload,type SignedAudit} from "./signed-audit.js";
import {replayDynamicGovernance} from "./epistemic-governance.js";
import {optimizeProtectiveResources,type ProtectiveDomain} from "./epistemic-optimization.js";
export function evaluateAuthenticatedOptimization(records:readonly SignedAudit[],context:{scope:string;chainId:string;head:string;at:number},policy:unknown,supply:unknown,requirements:unknown,keys:{audit:KeyObject;authority:KeyObject;delivery:KeyObject;policy:KeyObject;supply:KeyObject;requirements:KeyObject}){
 const reject={status:"INDETERMINATE" as const};
 try{
 const ks=Object.values(keys);
 if(ks.length!==6||ks.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(ks.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==6)return reject;
 const g=replayDynamicGovernance(records,context.chainId,context.head,context.scope,context.at,keys.audit,keys.authority,keys.delivery);
 if(g.status!=="VERIFIED")return reject;
 const p=authenticateAuditPayload(policy,keys.policy)?.payload as Record<string,unknown>|undefined;
 const s=authenticateAuditPayload(supply,keys.supply)?.payload as Record<string,unknown>|undefined;
 const q=authenticateAuditPayload(requirements,keys.requirements)?.payload as Record<string,unknown>|undefined;
 if(!p||!s||!q||p.kind!=="allocation-policy-v1"||s.kind!=="allocation-supply-v1"||q.kind!=="allocation-requirements-v1")return reject;
 const cd=digest(context),pd=digest(policy);
 if([p,s,q].some(x=>x.contextDigest!==cd||typeof x.issuedAt!=="number"||!Number.isSafeInteger(x.issuedAt)||x.issuedAt>context.at))return reject;
 if(typeof p.issuedAt!=="number"||typeof s.issuedAt!=="number"||typeof q.issuedAt!=="number"||s.issuedAt<p.issuedAt||q.issuedAt<p.issuedAt||s.policyDigest!==pd||q.policyDigest!==pd||q.governanceDigest!==digest(g)||typeof p.budget!=="number")return reject;
 if(!Array.isArray(p.domains)||!Array.isArray(s.domains)||!Array.isArray(q.domains)||[p.domains,s.domains,q.domains].some(a=>a.length!==g.domains.length))return reject;
 const ds:ProtectiveDomain[]=[];
 for(const d of g.domains){
 const select=(a:unknown[])=>a.filter((x):x is Record<string,unknown>=>!!x&&typeof x==="object"&&(x as Record<string,unknown>).prime===d.prime);
 const pp=select(p.domains),ss=select(s.domains),qq=select(q.domains);
 if(pp.length!==1||ss.length!==1||qq.length!==1)return reject;
 const a=pp[0],b=ss[0],c=qq[0];
 if(!a||!b||!c||[a,b,c].some(x=>x.unit!==d.unit)||typeof a.minimum!=="number"||typeof a.weight!=="number"||typeof b.cost!=="number"||typeof b.availableLower!=="number"||typeof c.requiredLower!=="number"||typeof c.requiredUpper!=="number"||!Number.isSafeInteger(c.requiredLower)||c.requiredLower<0||c.requiredUpper<c.requiredLower)return reject;
 ds.push({prime:d.prime,unit:d.unit,required:c.requiredUpper,available:b.availableLower,minimum:a.minimum,cost:b.cost,weight:a.weight,historicalBurden:d.burden,historicalObligation:d.residual});
 }
 const result=optimizeProtectiveResources(ds,p.budget);
 return {...result,context,policyDigest:pd,supplyDigest:digest(supply),requirementsDigest:digest(requirements),governanceDigest:digest(g),authorization:"NOT_ESTABLISHED" as const,dischargeAuthorized:false};
 }catch{return reject;}
}
