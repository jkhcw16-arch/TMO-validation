import { types } from "node:util";
import { Status } from "../../validation/result.js";
import { canonicalize } from "../../validation/canonical.js";
import { LEFailureCode, type LEGuardId, type LEGuardResult, type LEProofObligationId, type LEProofObligationResult } from "./le-profile.types.js";

const definitions = {
  G_purpose:["purposeExists","purposeIdentified","purposeAuthorized"],
  G_authority:["actorIdentified","roleEstablished","actionIdentified","scopeEstablished","authorityCurrent"],
  G_evidence:["evidencePresent","evidenceValid","contextMatched"], G_relevance:["evidenceRelevant"],
  G_fairness:["classificationPresent","classificationUnique","classificationPermitted"], G_output:["outputPermitted"],
  G_human:["outputReviewable","reviewAvailable"], G_audit:["auditValid"]
} as const satisfies Record<LEGuardId,readonly LEProofObligationId[]>;
for(const ids of Object.values(definitions)) Object.freeze(ids);
export const LE_PROOF_OBLIGATIONS=Object.freeze(definitions);
export const LE_OBLIGATION_GUARD=Object.freeze(Object.fromEntries(Object.entries(LE_PROOF_OBLIGATIONS).flatMap(([g,ids])=>ids.map(id=>[id,g]))) as Record<LEProofObligationId,LEGuardId>);
const guards=Object.freeze(Object.keys(LE_PROOF_OBLIGATIONS) as LEGuardId[]);
const failures=new Set<string>(Object.values(LEFailureCode));
const own=(x:object,k:PropertyKey)=>Object.hasOwn(x,k);
function plain(x:unknown):x is Record<string,unknown>{
  if(!x||typeof x!=="object"||types.isProxy(x)||Array.isArray(x))return false;
  if(![Object.prototype,null].includes(Object.getPrototypeOf(x)))return false;
  return Reflect.ownKeys(x).every(k=>typeof k==="string"&&Object.getOwnPropertyDescriptor(x,k)?.enumerable===true&&
    own(Object.getOwnPropertyDescriptor(x,k)!,"value"));
}
function exact(x:Record<string,unknown>,keys:readonly string[]){return Object.keys(x).length===keys.length&&keys.every(k=>own(x,k));}
function dense(x:unknown,max:number):x is unknown[]{
  if(!Array.isArray(x)||types.isProxy(x)||Object.getPrototypeOf(x)!==Array.prototype||x.length>max||Reflect.ownKeys(x).length!==x.length+1)return false;
  for(let i=0;i<x.length;i++){const d=Object.getOwnPropertyDescriptor(x,String(i));if(!d||!d.enumerable||!own(d,"value"))return false;}
  return true;
}
const isGuard=(x:unknown):x is LEGuardId=>typeof x==="string"&&own(LE_PROOF_OBLIGATIONS,x);
const isFailure=(x:unknown):x is LEFailureCode=>typeof x==="string"&&failures.has(x);
const admissible: Record<LEGuardId, readonly LEFailureCode[]> = {
 G_purpose:[LEFailureCode.PURPOSE_MISSING,LEFailureCode.PURPOSE_INVALID],
 G_authority:[LEFailureCode.AUTHORITY_MISSING,LEFailureCode.AUTHORITY_INVALID],
 G_evidence:[LEFailureCode.EVIDENCE_MISSING,LEFailureCode.EVIDENCE_INVALID,LEFailureCode.EVIDENCE_CONFLICT,LEFailureCode.INSUFFICIENT_EVIDENCE],
 G_relevance:[LEFailureCode.IRRELEVANT_FACTOR,LEFailureCode.RELEVANCE_UNDETERMINED],
 G_fairness:[LEFailureCode.FACTOR_POLICY_MISSING,LEFailureCode.FACTOR_POLICY_CONFLICT,LEFailureCode.PROTECTED_TRAIT,LEFailureCode.PROTECTED_TRAIT_PROXY],
 G_output:[LEFailureCode.GUILT_INFERENCE,LEFailureCode.DANGEROUSNESS_INFERENCE,LEFailureCode.HUMAN_REVIEW_REQUIRED,LEFailureCode.AUTHORITY_INVALID,LEFailureCode.ENFORCEMENT_ACTION_PROHIBITED],
 G_human:[LEFailureCode.HUMAN_REVIEW_REQUIRED,LEFailureCode.REVIEWABILITY_INVALID],
 G_audit:[LEFailureCode.AUDIT_INVALID]
};
function proofRow(x:unknown):LEProofObligationResult|undefined{
  if(!plain(x)||typeof x.obligation!=="string"||!own(LE_OBLIGATION_GUARD,x.obligation))return undefined;
  const obligation=x.obligation as LEProofObligationId;
  if(x.status===Status.VALID&&exact(x,["obligation","status"]))return {obligation,status:Status.VALID};
  if((x.status===Status.INVALID||x.status===Status.INDETERMINATE)&&exact(x,["obligation","status","failure"])&&isFailure(x.failure)&&admissible[LE_OBLIGATION_GUARD[obligation]].includes(x.failure))
    return {obligation,status:x.status,failure:x.failure};
  return undefined;
}
function runtimeRow(x:unknown):LEGuardResult|undefined{
  if(!plain(x)||!isGuard(x.guard))return undefined;
  if(x.status===Status.VALID&&exact(x,["guard","status"]))return {guard:x.guard,status:Status.VALID};
  if((x.status===Status.INVALID||x.status===Status.INDETERMINATE)&&isFailure(x.failure)&&admissible[x.guard].includes(x.failure)&&
    (exact(x,["guard","status","failure"])||(exact(x,["guard","status","failure","details"])&&typeof x.details==="string")))
    return {guard:x.guard,status:x.status,failure:x.failure,...(typeof x.details==="string"?{details:x.details}:{})};
  return undefined;
}
export const proofValid=(obligation:LEProofObligationId):LEProofObligationResult=>({obligation,status:Status.VALID});
export const proofInvalid=(obligation:LEProofObligationId,failure:LEFailureCode):LEProofObligationResult=>({obligation,status:Status.INVALID,failure});
export const proofIndeterminate=(obligation:LEProofObligationId,failure:LEFailureCode):LEProofObligationResult=>({obligation,status:Status.INDETERMINATE,failure});
export interface LEGuardProofResult {readonly guard:LEGuardId;readonly status:Status;readonly discharged:boolean;readonly obligations:readonly LEProofObligationResult[];readonly failed:readonly LEProofObligationResult[];readonly indeterminate:readonly LEProofObligationResult[];}
const frozen=<T extends object>(x:T):Readonly<T>=>Object.freeze(x);
function result(guard:LEGuardId,status:Status,obligations:LEProofObligationResult[],failed:LEProofObligationResult[],indeterminate:LEProofObligationResult[]):LEGuardProofResult{
  for(const r of obligations)Object.freeze(r);
  return frozen({guard,status,discharged:status===Status.VALID,obligations:frozen(obligations),failed:frozen(failed),indeterminate:frozen(indeterminate)});
}
/** Structural only: caller-supplied obligation rows are not evidence authentication. */
export function dischargeLEGuard(guard:LEGuardId,results:readonly LEProofObligationResult[]):LEGuardProofResult {
  try{
    if(!isGuard(guard)||!dense(results,32))return result(guard,Status.INDETERMINATE,[],[],[]);
    const required=LE_PROOF_OBLIGATIONS[guard], rows:LEProofObligationResult[]=[], counts=new Map<LEProofObligationId,number>();
    let malformed=false;
    for(let i=0;i<results.length;i++){
      const raw=Object.getOwnPropertyDescriptor(results,String(i))!.value;
      const r=proofRow(raw);
      if(!r||LE_OBLIGATION_GUARD[r.obligation]!==guard){malformed=true;continue;}
      rows.push(r);counts.set(r.obligation,(counts.get(r.obligation)??0)+1);
    }
    const complete=!malformed&&rows.length===required.length&&required.every(id=>counts.get(id)===1);
    const failed=rows.filter(r=>r.status===Status.INVALID);
    if(failed.length)return result(guard,Status.INVALID,rows,failed,[]);
    if(!complete)return result(guard,Status.INDETERMINATE,rows,[],rows);
    const unresolved=rows.filter(r=>r.status===Status.INDETERMINATE);
    return result(guard,unresolved.length?Status.INDETERMINATE:Status.VALID,rows,[],unresolved);
  }catch{return result(guard,Status.INDETERMINATE,[],[],[]);}
}
export type LEProofPackage=Readonly<Partial<Record<LEGuardId,readonly LEProofObligationResult[]>>>;
export interface LEProfileProofResult {readonly status:Status;readonly discharged:boolean;readonly guards:readonly LEGuardProofResult[];}
/** Structural only. Use qualifyLEReview for the separate authenticated review policy. */
export function dischargeLEProfile(pkg:LEProofPackage):LEProfileProofResult {
  try{
    if(!plain(pkg))return frozen({status:Status.INDETERMINATE,discharged:false,guards:frozen(guards.map(g=>dischargeLEGuard(g,[])))});
    const badKeys=Object.keys(pkg).some(k=>!isGuard(k));
    const rows=guards.map(g=>dischargeLEGuard(g,(own(pkg,g)?pkg[g]:[]) as readonly LEProofObligationResult[]));
    const status=rows.some(g=>g.status===Status.INVALID)?Status.INVALID:
      badKeys||rows.some(g=>g.status===Status.INDETERMINATE)?Status.INDETERMINATE:Status.VALID;
    return frozen({status,discharged:status===Status.VALID,guards:frozen(rows)});
  }catch{return frozen({status:Status.INDETERMINATE,discharged:false,guards:frozen(guards.map(g=>dischargeLEGuard(g,[])))});}
}
/** Bijective, well-formed runtime/proof coverage plus recomputation of the supplied proof.
 * Agreement is not factual verification or action authorization. */
export function validateGuardProofConsistency(runtime:readonly LEGuardResult[],proof:LEProfileProofResult){
  const mismatches:{guard:LEGuardId;guardStatus:Status;proofStatus:Status}[]=[],issues:string[]=[];
  try {
    if(!dense(runtime,guards.length)||!plain(proof)||!exact(proof,["status","discharged","guards"])||!dense(proof.guards,guards.length))
      return {consistent:false,mismatches,issues:["MALFORMED_OR_INCOMPLETE_PROFILE"]} as const;
    const rm=new Map<LEGuardId,LEGuardResult>(),pm=new Map<LEGuardId,LEGuardProofResult>();
    for(const v of runtime){const g=runtimeRow(v);if(!g||rm.has(g.guard)){issues.push("MALFORMED_OR_DUPLICATE_RUNTIME_GUARD");continue;}rm.set(g.guard,g);}
    for(const v of proof.guards){
      if(!plain(v)||!exact(v,["guard","status","discharged","obligations","failed","indeterminate"])||!isGuard(v.guard)||pm.has(v.guard)||
        !dense(v.obligations,32)||!dense(v.failed,32)||!dense(v.indeterminate,32)||[...v.obligations,...v.failed,...v.indeterminate].some(r=>!proofRow(r))){
        issues.push("MALFORMED_OR_DUPLICATE_PROOF_GUARD");continue;
      }
      const raw=v as unknown as LEGuardProofResult, recomputed=dischargeLEGuard(raw.guard,raw.obligations);
      if(canonicalize(raw)!==canonicalize(recomputed))issues.push("PROOF_GUARD_SUMMARY_MISMATCH");
      pm.set(raw.guard,recomputed);
    }
    if(rm.size!==guards.length||pm.size!==guards.length)issues.push("INCOMPLETE_GUARD_COVERAGE");
    if(pm.size===guards.length){
      const computed=dischargeLEProfile(Object.fromEntries(guards.map(g=>[g,pm.get(g)!.obligations])));
      if(proof.status!==computed.status||proof.discharged!==computed.discharged)issues.push("PROOF_PROFILE_SUMMARY_MISMATCH");
    }
    for(const guard of guards){
      const r=rm.get(guard),p=pm.get(guard);
      if(!r||!p)continue;
      if(r.status!==p.status)mismatches.push({guard,guardStatus:r.status,proofStatus:p.status});
      else if(r.status!==Status.VALID){
        const relevant=r.status===Status.INVALID?p.failed:p.indeterminate;
        if(!relevant.some(x=>x.status===r.status&&x.failure===r.failure))issues.push("RUNTIME_FAILURE_NOT_BOUND_TO_PROOF");
      }
    }
    return {consistent:mismatches.length===0&&issues.length===0,mismatches,issues} as const;
  }catch{return {consistent:false,mismatches,issues:[...issues,"MALFORMED_PROFILE"]} as const;}
}
