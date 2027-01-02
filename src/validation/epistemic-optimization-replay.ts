import type {KeyObject} from "node:crypto";
import {digest} from "./canonical.js";
import {verifyLineage} from "./audit-lineage.js";
import {authenticateAuditPayload,type SignedAudit} from "./signed-audit.js";
import {evaluateDerivedOptimization} from "./epistemic-optimization-derived.js";
type Inputs=Parameters<typeof evaluateDerivedOptimization>;
export function replayDerivedOptimization(records:readonly SignedAudit[],chainId:string,head:string,scope:string,at:number,logKey:KeyObject,keys:Inputs[5],snapshots:readonly {records:Inputs[0];context:Inputs[1];policy:Inputs[2];supply:Inputs[3];evidence:Inputs[4]}[]){
 const reject={status:"INDETERMINATE" as const};
 try{
 const ks=[logKey,...Object.values(keys)];
 if(ks.length!==9||ks.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(ks.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==9||!scope.trim()||!Number.isSafeInteger(at)||!verifyLineage(records,chainId,logKey,head)||records.length!==snapshots.length)return reject;
 let last=-Infinity;
 let prior:Inputs[0]=[];
 const history=[];
 for(const [i,record] of records.entries()){
 const s=snapshots[i];
 const p=(authenticateAuditPayload(record,logKey)?.payload as {data?:Record<string,unknown>}|undefined)?.data;
 if(!s||!p||p.kind!=="derived-optimization-v1"||p.scope!==scope||typeof p.at!=="number"||!Number.isSafeInteger(p.at)||p.at<=last||p.at>at||s.context.scope!==scope||s.context.at!==p.at||p.snapshotDigest!==digest(s)||s.records.length<prior.length||prior.some((r,j)=>digest(r)!==digest(s.records[j])))return reject;
 if(i>0&&s.context.chainId!==snapshots[0]?.context.chainId)return reject;
 const result=evaluateDerivedOptimization(s.records,s.context,s.policy,s.supply,s.evidence,keys);
 if((result.status!=="OPTIMAL"&&result.status!=="INFEASIBLE")||p.resultDigest!==digest(result))return reject;
 history.push({at:p.at,snapshotDigest:p.snapshotDigest,resultDigest:p.resultDigest,result});
 last=p.at;prior=s.records;
 }
 return {status:"VERIFIED" as const,scope,chainId,head,at,history,dischargeAuthorized:false};
 }catch{return reject;}
}
