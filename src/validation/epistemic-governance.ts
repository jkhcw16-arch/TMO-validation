import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { verifyLineage } from "./audit-lineage.js";
import { authenticateAuditPayload, type SignedAudit } from "./signed-audit.js";
const primes=[2,3,7,11,13] as const;
export function replayDynamicGovernance(records:readonly SignedAudit[],chainId:string,head:string,scope:string,at:number,audit:KeyObject,authority:KeyObject,verifier:KeyObject){
 const reject={status:"INDETERMINATE" as const};
 try{
  const keys=[audit,authority,verifier];
  if(!scope.trim()||!Number.isSafeInteger(at)||keys.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(keys.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==3||!verifyLineage(records,chainId,audit,head))return reject;
  const states=new Map<number,{required:number;delivered:number;burden:number;last:number;unit:string;responsible:string}>();
  const seen=new Set<string>();let last=-Infinity;
  for(const record of records){
   const d=(authenticateAuditPayload(record,audit)?.payload as {data?:Record<string,unknown>}|undefined)?.data;
   if(!d||typeof d.at!=="number"||!Number.isSafeInteger(d.at)||d.at<last||d.at>at)return reject;
   const key=d.kind==="requirement"?authority:d.kind==="delivery"?verifier:null;
   if(!key)return reject;
   const p=authenticateAuditPayload(d.attestation,key)?.payload as Record<string,unknown>|undefined;
   if(!p||p.kind!==d.kind||p.scope!==scope||p.chainId!==chainId||p.at!==d.at||typeof p.prime!=="number"||!primes.some(x=>x===p.prime)||typeof p.quantity!=="number"||!Number.isSafeInteger(p.quantity)||p.quantity<0||typeof p.unit!=="string"||!p.unit.trim()||typeof p.responsible!=="string"||!p.responsible.trim())return reject;
   const id=digest(d.attestation);if(seen.has(id))return reject;seen.add(id);
   let s=states.get(p.prime);
   if(!s){if(d.kind!=="requirement"||p.quantity===0)return reject;s={required:0,delivered:0,burden:0,last:d.at,unit:p.unit,responsible:p.responsible};states.set(p.prime,s);}
   if(s.unit!==p.unit||s.responsible!==p.responsible)return reject;
   s.burden+=Math.max(0,s.required-s.delivered)*(d.at-s.last);
   if(d.kind==="requirement"){if(p.quantity<s.required)return reject;s.required=p.quantity;}
   else {if(p.quantity===0||p.quantity>Math.max(0,s.required-s.delivered)||typeof p.deliveryId!=="string"||!p.deliveryId.trim()||seen.has("delivery:"+p.deliveryId))return reject;seen.add("delivery:"+p.deliveryId);s.delivered+=p.quantity;}
   if(!Number.isSafeInteger(s.burden)||!Number.isSafeInteger(s.delivered))return reject;
   s.last=d.at;last=d.at;
  }
  const domains=Array.from(states,([prime,s])=>{const residual=s.required-s.delivered;return {prime,...s,residual,burden:s.burden+residual*(at-s.last),last:at};}).sort((a,b)=>a.prime-b.prime);
  if(domains.some(s=>!Number.isSafeInteger(s.burden)))return reject;
  return {status:"VERIFIED" as const,domains,head,scope,at};
 }catch{return reject;}
}
