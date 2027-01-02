import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { authenticateAuditPayload } from "./signed-audit.js";
type Bounds={lower:number;upper:number};
function bounds(x:unknown):x is Bounds {
 const b=x as Bounds|undefined;
 return !!b&&Number.isFinite(b.lower)&&Number.isFinite(b.upper)&&b.lower>=0&&b.upper>=b.lower;
}
export function evaluateRiskResources(context:{scope:string;prime:number;at:number;unit:string},policy:unknown,risk:unknown,capacity:unknown,policyKey:KeyObject,riskKey:KeyObject,capacityKey:KeyObject){
 const reject={status:"INDETERMINATE" as const};
 try{
 const keys=[policyKey,riskKey,capacityKey];
 if(!context.scope.trim()||!context.unit.trim()||![2,3,7,11,13].includes(context.prime)||!Number.isSafeInteger(context.at)||keys.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(keys.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==3)return reject;
 const p=authenticateAuditPayload(policy,policyKey)?.payload as Record<string,unknown>|undefined;
 const r=authenticateAuditPayload(risk,riskKey)?.payload as Record<string,unknown>|undefined;
 const c=authenticateAuditPayload(capacity,capacityKey)?.payload as Record<string,unknown>|undefined;
 const cd=digest(context),pd=digest(policy);
 if(!p||!r||!c||p.kind!=="risk-resource-policy-v1"||r.kind!=="risk-observation-v1"||c.kind!=="capacity-observation-v1")return reject;
 if([p,r,c].some(x=>x.contextDigest!==cd||typeof x.issuedAt!=="number"||!Number.isSafeInteger(x.issuedAt)||x.issuedAt>context.at))return reject;
 if(typeof p.issuedAt!=="number"||typeof r.issuedAt!=="number"||typeof c.issuedAt!=="number"||r.issuedAt<p.issuedAt||c.issuedAt<p.issuedAt||r.policyDigest!==pd||c.policyDigest!==pd)return reject;
 if(!bounds(p.coefficient)||!bounds(r.level)||!bounds(r.growth)||!bounds(c.capacity))return reject;
 const lower=Math.ceil(Math.max(0,p.coefficient.lower*(r.level.lower+r.growth.lower)-c.capacity.upper));
 const upper=Math.ceil(Math.max(0,p.coefficient.upper*(r.level.upper+r.growth.upper)-c.capacity.lower));
 if(!Number.isSafeInteger(lower)||!Number.isSafeInteger(upper)||upper<lower)return reject;
 return {status:"BOUNDED" as const,context,requirement:{lower,upper},policyDigest:pd,riskDigest:digest(risk),capacityDigest:digest(capacity)};
 }catch{return reject;}
}
