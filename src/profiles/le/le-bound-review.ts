/**
 * Authenticated, narrow LE review qualification. This is not a legal determination,
 * general evidence-truth evaluator, or operational authorization.
 * Legacy proof-row APIs remain structural checks; they cannot establish this receipt.
 */
import { createHash, KeyObject } from "node:crypto";
import { types } from "node:util";
import { canonicalize, digest } from "../../validation/canonical.js";
import { authenticateAuditPayload, type SignedAudit } from "../../validation/signed-audit.js";
import { Status } from "../../validation/result.js";
import { LEFailureCode as F, LEOutputDisposition, type LEGuardId, type LEGuardResult, type LEProofObligationId, type LEProofObligationResult } from "./le-profile.types.js";
import { LE_PROOF_OBLIGATIONS, dischargeLEProfile, proofValid, proofInvalid, proofIndeterminate, type LEProfileProofResult, validateGuardProofConsistency } from "./le-profile.proofs.js";

export const LE_BOUND_REVIEW_SCHEMA = "TMO_LE_BOUND_REVIEW_V1" as const;
export interface LEReviewRequest {
  readonly schema:"TMO_LE_REVIEW_REQUEST_V1"; readonly matterId:string; readonly propositionId:string;
  readonly purposeId:string; readonly actorId:string; readonly role:string; readonly action:string; readonly scope:string; readonly cutoff:string;
  readonly factors:readonly {readonly id:string;readonly valueDigest:string}[];
  readonly output:"INFORMATION"|"RECOMMENDATION"|"GUILT"|"DANGEROUSNESS"|"ENFORCEMENT_ACTION";
}
export interface LEReviewPolicy {
  readonly schema:"TMO_LE_REVIEW_POLICY_V1"; readonly matterId:string; readonly propositionId:string;
  readonly purposeId:string; readonly actorId:string; readonly role:string; readonly action:string; readonly scopes:readonly string[];
  readonly validFrom:string; readonly validThrough:string;
  readonly factors:readonly {readonly id:string;readonly classification:"PERMITTED"|"PROTECTED_TRAIT"|"PROHIBITED_PROXY"|"UNDETERMINED";readonly relevant:boolean}[];
}
export interface LEEvidenceReceipt {
  readonly schema:"TMO_LE_EVIDENCE_RECEIPT_V1";readonly sourceId:string;readonly receiptId:string;
  readonly matterId:string;readonly propositionId:string;readonly factorId:string;readonly valueDigest:string;
  readonly kind:"SUBSTANTIVE"|"HANDLING";readonly artifactDigest:string;readonly observedAt:string;readonly capturedAt:string;
}
/** Substantive lane is intentionally restricted to this parsed observation format.
 * The independently retained raw member bytes, rather than a submitted digest alone,
 * must contain the actual value. It is not a parser for arbitrary discovery exports.
 */
export interface LEObservedFact {
  readonly schema:"TMO_LE_OBSERVED_FACT_V1";readonly matterId:string;readonly propositionId:string;readonly factorId:string;readonly value:unknown;
}
export interface LEObservedEvidence {readonly receipt:SignedAudit;readonly observedBytesBase64:string}
export interface LEHumanReviewReceipt {
  readonly schema:"TMO_LE_HUMAN_REVIEW_V1";readonly matterId:string;readonly cutoff:string;readonly requestDigest:string;
  readonly available:boolean;readonly reviewable:boolean;
}
export interface LEAuditReceipt {
  readonly schema:"TMO_LE_REVIEW_AUDIT_V1";readonly matterId:string;readonly cutoff:string;readonly requestDigest:string;
  readonly policyDigest:string;readonly reviewDigest:string;readonly registryDigest:string;readonly evidenceDigests:readonly string[];
}
export interface LEBoundReviewInput {
  readonly request:LEReviewRequest;readonly policy:SignedAudit;readonly evidence:readonly LEObservedEvidence[];
  readonly humanReview:SignedAudit;readonly audit:SignedAudit;
}
/** All trust, including expected digests, must be provisioned independently of the request.
 * Keys alone do not prove independent human custody; origin IDs are trusted registry data.
 */
export interface LEReviewTrust {
  readonly policyKey:KeyObject;readonly reviewKey:KeyObject;readonly auditKey:KeyObject;
  readonly expectedPolicyDigest:string;readonly expectedReviewDigest:string;readonly expectedAuditDigest:string;readonly expectedRegistryDigest:string;
  readonly sources:readonly {readonly sourceId:string;readonly originId:string;readonly key:KeyObject}[];
}
export interface LEBoundReview {
  readonly schema:typeof LE_BOUND_REVIEW_SCHEMA;readonly requestDigest:string|null;readonly policyDigest:string|null;
  readonly reviewDigest:string|null;readonly auditDigest:string|null;readonly registryDigest:string|null;readonly evidenceDigests:readonly string[];
  readonly support:readonly {readonly factorId:string;readonly origins:readonly string[];readonly receipts:readonly {readonly sourceId:string;readonly originId:string;readonly receiptId:string;readonly evidenceDigest:string;readonly artifactDigest:string}[]}[];
  readonly proof:LEProfileProofResult;readonly guards:readonly LEGuardResult[];readonly status:Status;
  readonly disposition:LEOutputDisposition;readonly authorization:"NOT_AUTHORIZED";readonly limitations:readonly string[];
  readonly resultDigest:string;
}
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const id=(v:unknown):v is string=>typeof v==="string"&&ID.test(v);
const hex=(v:unknown):v is string=>typeof v==="string"&&HEX.test(v);
const time=(v:unknown):v is string=>typeof v==="string"&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;
const distinct=(v:readonly string[])=>new Set(v).size===v.length;
const exact=(v:unknown,k:readonly string[]):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const keys=(v:unknown):v is KeyObject=>!!v&&typeof v==="object"&&!types.isProxy(v)&&v instanceof KeyObject&&v.type==="public"&&v.asymmetricKeyType==="ed25519";

// Snapshot only bounded, ordinary JSON data; reject accessors, proxies, subclasses,
// extra array properties, sparse arrays, cycles, and values outside the data contract.
function snapshot(v:unknown):unknown {
  let nodes=0,bytes=0;const ancestors=new WeakSet<object>();
  function visit(x:unknown,depth:number):unknown {
    if(++nodes>12000||depth>14)throw Error("LE_INPUT_BOUND");
    if(x===null||typeof x==="boolean")return x;
    if(typeof x==="string"){bytes+=Buffer.byteLength(x);if(bytes>512*1024)throw Error("LE_INPUT_BOUND");return x;}
    if(typeof x==="number"&&Number.isFinite(x))return x;
    if(!x||typeof x!=="object"||types.isProxy(x)||ancestors.has(x))throw Error("LE_INPUT_SHAPE");
    ancestors.add(x);
    try {
      const array=Array.isArray(x), proto=Object.getPrototypeOf(x), own=Reflect.ownKeys(x);
      if(own.length>129||array&&proto!==Array.prototype||!array&&proto!==Object.prototype&&proto!==null)throw Error("LE_INPUT_SHAPE");
      if(array&&own.length!==x.length+1)throw Error("LE_INPUT_SHAPE");
      const out:Record<string,unknown>=Object.create(null);
      const names=array?Array.from({length:x.length},(_,i)=>String(i)):own;
      for(const name of names){
        if(typeof name!=="string"||name.length>128)throw Error("LE_INPUT_SHAPE");
        bytes+=Buffer.byteLength(name);if(bytes>512*1024)throw Error("LE_INPUT_BOUND");
        const d=Object.getOwnPropertyDescriptor(x,name);
        if(!d||!d.enumerable||!Object.hasOwn(d,"value"))throw Error("LE_INPUT_SHAPE");
        out[name]=visit(d.value,depth+1);
      }
      return array?Array.from({length:x.length},(_,i)=>out[String(i)]):out;
    }finally{ancestors.delete(x);}
  }
  return visit(v,0);
}
function freeze<T>(x:T):T {if(x&&typeof x==="object"){for(const v of Object.values(x))freeze(v);Object.freeze(x);}return x;}
function signed(v:unknown):v is SignedAudit {
  return exact(v,["version","payload","digest","signature"])&&v.version==="audit-v1"&&typeof v.payload==="string"&&Buffer.byteLength(v.payload)<=64*1024&&hex(v.digest)&&typeof v.signature==="string"&&v.signature.length===88;
}
function auth(v:unknown,key:KeyObject):unknown {
  if(!signed(v))return null;
  const a=authenticateAuditPayload(v,key);return a?snapshot(a.payload):null;
}
function request(v:unknown):v is LEReviewRequest {
  if(!exact(v,["schema","matterId","propositionId","purposeId","actorId","role","action","scope","cutoff","factors","output"])||v.schema!=="TMO_LE_REVIEW_REQUEST_V1"||![v.matterId,v.propositionId,v.purposeId,v.actorId,v.role,v.action,v.scope].every(id)||!time(v.cutoff)||!Array.isArray(v.factors)||v.factors.length>32||!["INFORMATION","RECOMMENDATION","GUILT","DANGEROUSNESS","ENFORCEMENT_ACTION"].includes(v.output as string))return false;
  return v.factors.every(f=>exact(f,["id","valueDigest"])&&id(f.id)&&hex(f.valueDigest));
}
function policy(v:unknown):v is LEReviewPolicy {
  if(!exact(v,["schema","matterId","propositionId","purposeId","actorId","role","action","scopes","validFrom","validThrough","factors"])||v.schema!=="TMO_LE_REVIEW_POLICY_V1"||![v.matterId,v.propositionId,v.purposeId,v.actorId,v.role,v.action].every(id)||!time(v.validFrom)||!time(v.validThrough)||v.validFrom>v.validThrough||!Array.isArray(v.scopes)||v.scopes.length===0||!v.scopes.every(id)||!distinct(v.scopes)||!Array.isArray(v.factors)||v.factors.length>32)return false;
  return v.factors.every(f=>exact(f,["id","classification","relevant"])&&id(f.id)&&["PERMITTED","PROTECTED_TRAIT","PROHIBITED_PROXY","UNDETERMINED"].includes(f.classification as string)&&typeof f.relevant==="boolean")&&distinct(v.factors.map(f=>f.id));
}
function observation(v:unknown):v is LEEvidenceReceipt {
  return exact(v,["schema","sourceId","receiptId","matterId","propositionId","factorId","valueDigest","kind","artifactDigest","observedAt","capturedAt"])&&v.schema==="TMO_LE_EVIDENCE_RECEIPT_V1"&&[v.sourceId,v.receiptId,v.matterId,v.propositionId,v.factorId].every(id)&&hex(v.valueDigest)&&hex(v.artifactDigest)&&["SUBSTANTIVE","HANDLING"].includes(v.kind as string)&&time(v.observedAt)&&time(v.capturedAt)&&v.observedAt<=v.capturedAt;
}
function observedBytes(v:unknown):Buffer|null {
  if(typeof v!=="string"||v.length>21848)return null;
  const b=Buffer.from(v,"base64");
  return b.length>0&&b.length<=16384&&b.toString("base64")===v?b:null;
}
function fact(b:Buffer,e:LEEvidenceReceipt):boolean{
  try{
    const text=new TextDecoder("utf-8",{fatal:true}).decode(b);
    const f=snapshot(JSON.parse(text));
    return exact(f,["schema","matterId","propositionId","factorId","value"])&&f.schema==="TMO_LE_OBSERVED_FACT_V1"&&f.matterId===e.matterId&&f.propositionId===e.propositionId&&f.factorId===e.factorId&&canonicalize(f)===text&&digest(f.value)===e.valueDigest;
  }catch{return false;}
}
function review(v:unknown,r:LEReviewRequest,d:string):v is LEHumanReviewReceipt {
  return exact(v,["schema","matterId","cutoff","requestDigest","available","reviewable"])&&v.schema==="TMO_LE_HUMAN_REVIEW_V1"&&v.matterId===r.matterId&&v.cutoff===r.cutoff&&v.requestDigest===d&&typeof v.available==="boolean"&&typeof v.reviewable==="boolean";
}
function audit(v:unknown,r:LEReviewRequest,d:string,p:string,h:string,registry:string,ev:readonly string[]):v is LEAuditReceipt {
  return exact(v,["schema","matterId","cutoff","requestDigest","policyDigest","reviewDigest","registryDigest","evidenceDigests"])&&v.schema==="TMO_LE_REVIEW_AUDIT_V1"&&v.matterId===r.matterId&&v.cutoff===r.cutoff&&v.requestDigest===d&&v.policyDigest===p&&v.reviewDigest===h&&v.registryDigest===registry&&Array.isArray(v.evidenceDigests)&&canonicalize(v.evidenceDigests)===canonicalize(ev);
}
const guardIds=Object.keys(LE_PROOF_OBLIGATIONS) as LEGuardId[];
const fallback:Record<LEGuardId,F>={G_purpose:F.PURPOSE_MISSING,G_authority:F.AUTHORITY_MISSING,G_evidence:F.INSUFFICIENT_EVIDENCE,G_relevance:F.RELEVANCE_UNDETERMINED,G_fairness:F.FACTOR_POLICY_MISSING,G_output:F.HUMAN_REVIEW_REQUIRED,G_human:F.HUMAN_REVIEW_REQUIRED,G_audit:F.AUDIT_INVALID};
type LERegistry=Pick<LEReviewTrust,"policyKey"|"reviewKey"|"auditKey"|"sources">;
function trustRegistry(t:LERegistry){
  if(!t||![t.policyKey,t.reviewKey,t.auditKey].every(keys)||!Array.isArray(t.sources)||t.sources.length>64)throw Error("LE_TRUST_UNAVAILABLE");
  const used:KeyObject[]=[t.policyKey,t.reviewKey,t.auditKey];
  if(used[0]!.equals(used[1]!)||used[0]!.equals(used[2]!)||used[1]!.equals(used[2]!))throw Error("LE_TRUST_KEY_REUSE");
  const map=new Map<string,{originId:string;key:KeyObject}>();
  for(const s of t.sources){
    if(!id(s.sourceId)||!id(s.originId)||!keys(s.key)||map.has(s.sourceId)||used.some(k=>k.equals(s.key)))throw Error("LE_TRUST_SOURCE_COLLISION");
    used.push(s.key);map.set(s.sourceId,{originId:s.originId,key:s.key});
  }
  const keyDigest=(k:KeyObject)=>createHash("sha256").update(k.export({type:"spki",format:"der"})).digest("hex");
  const registryDigest=digest({schema:"TMO_LE_TRUST_REGISTRY_V1",policyKey:keyDigest(t.policyKey),reviewKey:keyDigest(t.reviewKey),auditKey:keyDigest(t.auditKey),
    sources:[...map].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([sourceId,s])=>({sourceId,originId:s.originId,key:keyDigest(s.key)}))});
  return {map,registryDigest};
}
/** Computes identity of supplied trusted registry; does not establish its authority. */
export function computeLEReviewRegistryDigest(registry:LERegistry):string{return trustRegistry(registry).registryDigest;}

export function qualifyLEReview(input:LEBoundReviewInput,trust:LEReviewTrust):LEBoundReview {
  const rows=new Map<LEProofObligationId,LEProofObligationResult>();
  for(const g of guardIds)for(const o of LE_PROOF_OBLIGATIONS[g])rows.set(o,proofIndeterminate(o,fallback[g]));
  const limitations:string[]=[];
  const supportMap=new Map<string,{sourceId:string;originId:string;receiptId:string;evidenceDigest:string;artifactDigest:string}[]>();
  let requestDigest:string|null=null,policyDigest:string|null=null,reviewDigest:string|null=null,auditDigest:string|null=null,registryDigest:string|null=null,evidenceDigests:string[]=[];
  const put=(o:LEProofObligationId,status:Status,f:F)=>rows.set(o,status===Status.VALID?proofValid(o):status===Status.INVALID?proofInvalid(o,f):proofIndeterminate(o,f));
  const pass=(o:LEProofObligationId)=>put(o,Status.VALID,F.INSUFFICIENT_EVIDENCE);
  const deny=(o:LEProofObligationId,f:F)=>put(o,Status.INVALID,f);
  const hold=(o:LEProofObligationId,f:F)=>put(o,Status.INDETERMINATE,f);
  try {
    const x=snapshot(input);
    if(!exact(x,["request","policy","evidence","humanReview","audit"])||!request(x.request)||!Array.isArray(x.evidence)||x.evidence.length>64)throw Error("LE_REQUEST_MALFORMED");
    const r=x.request;requestDigest=digest(r);
    pass("purposeExists");pass("purposeIdentified");pass("actorIdentified");pass("roleEstablished");pass("actionIdentified");
    if(r.output==="GUILT")deny("outputPermitted",F.GUILT_INFERENCE);
    else if(r.output==="DANGEROUSNESS")deny("outputPermitted",F.DANGEROUSNESS_INFERENCE);
    else if(r.output==="ENFORCEMENT_ACTION")deny("outputPermitted",F.ENFORCEMENT_ACTION_PROHIBITED);
    else pass("outputPermitted");
    const registry=trustRegistry(trust);registryDigest=registry.registryDigest;
    if(![trust.expectedPolicyDigest,trust.expectedReviewDigest,trust.expectedAuditDigest,trust.expectedRegistryDigest].every(hex)||registryDigest!==trust.expectedRegistryDigest)throw Error("LE_TRUST_REGISTRY_MISMATCH");
    const sources=registry.map;
    const p=auth(x.policy,trust.policyKey);
    if(signed(x.policy))policyDigest=digest(x.policy);
    if(!policy(p)||policyDigest!==trust.expectedPolicyDigest||p.matterId!==r.matterId||p.propositionId!==r.propositionId){
      limitations.push("POLICY_UNVERIFIED_OR_CONTEXT_MISMATCH");
    }else{
      const samePurpose=p.purposeId===r.purposeId;
      if(samePurpose)pass("purposeAuthorized");else deny("purposeAuthorized",F.PURPOSE_INVALID);
      if(p.actorId!==r.actorId)deny("actorIdentified",F.AUTHORITY_INVALID);
      if(p.role!==r.role)deny("roleEstablished",F.AUTHORITY_INVALID);
      if(p.action!==r.action)deny("actionIdentified",F.AUTHORITY_INVALID);
      if(p.scopes.includes(r.scope))pass("scopeEstablished");else deny("scopeEstablished",F.AUTHORITY_INVALID);
      if(p.validFrom<=r.cutoff&&r.cutoff<=p.validThrough)pass("authorityCurrent");else hold("authorityCurrent",F.AUTHORITY_MISSING);
      const fids=r.factors.map(f=>f.id);
      const specs=r.factors.map(f=>p.factors.find(a=>a.id===f.id));
      if(!distinct(fids))deny("classificationUnique",F.FACTOR_POLICY_CONFLICT);else pass("classificationUnique");
      if(r.factors.length&&specs.every(Boolean))pass("classificationPresent");
      if(specs.some(f=>f?.classification==="PROTECTED_TRAIT"))deny("classificationPermitted",F.PROTECTED_TRAIT);
      else if(specs.some(f=>f?.classification==="PROHIBITED_PROXY"))deny("classificationPermitted",F.PROTECTED_TRAIT_PROXY);
      else if(specs.length&&specs.every(f=>f?.classification==="PERMITTED"))pass("classificationPermitted");
      if(specs.some(f=>f?.relevant===false))deny("evidenceRelevant",F.IRRELEVANT_FACTOR);
      else if(specs.length&&specs.every(f=>f?.relevant===true))pass("evidenceRelevant");
    }
    const observed=new Map<string,Set<string>>(), seen=new Set<string>();
    let invalidEvidence=false, contextMismatch=false, conflict=false, late=false;
    for(const item of x.evidence){
      if(!exact(item,["receipt","observedBytesBase64"])||!signed(item.receipt)){invalidEvidence=true;continue;}
      const a=item.receipt,b=observedBytes(item.observedBytesBase64);
      evidenceDigests.push(digest(item));
      let prelim:unknown;try{prelim=snapshot(JSON.parse(a.payload));}catch{invalidEvidence=true;continue;}
      if(!observation(prelim)){invalidEvidence=true;continue;}
      const source=sources.get(prelim.sourceId);
      const e=source?auth(a,source.key):null;
      if(!source||!observation(e)||seen.has(e.receiptId)){invalidEvidence=true;continue;}
      seen.add(e.receiptId);
      if(!b||createHash("sha256").update(b).digest("hex")!==e.artifactDigest){invalidEvidence=true;continue;}
      const factor=r.factors.find(f=>f.id===e.factorId);
      if(e.matterId!==r.matterId||e.propositionId!==r.propositionId||!factor){contextMismatch=true;continue;}
      if(e.capturedAt>r.cutoff){late=true;continue;}
      if(e.kind==="HANDLING")continue;
      if(!fact(b,e)){invalidEvidence=true;continue;}
      if(e.valueDigest!==factor.valueDigest){conflict=true;continue;}
      const origins=observed.get(e.factorId)??new Set<string>();
      origins.add(source.originId);observed.set(e.factorId,origins);
      const refs=supportMap.get(e.factorId)??[];
      refs.push({sourceId:e.sourceId,originId:source.originId,receiptId:e.receiptId,evidenceDigest:digest(item),artifactDigest:e.artifactDigest});
      supportMap.set(e.factorId,refs);
    }
    evidenceDigests.sort();
    if(!distinct(evidenceDigests))invalidEvidence=true;
    if(contextMismatch)deny("contextMatched",F.EVIDENCE_INVALID);
    else if(r.factors.length&&r.factors.every(f=>(observed.get(f.id)?.size??0)>0))pass("contextMatched");
    if(conflict)deny("evidenceValid",F.EVIDENCE_CONFLICT);
    else if(invalidEvidence)deny("evidenceValid",F.EVIDENCE_INVALID);
    else if(!late&&r.factors.length&&r.factors.every(f=>(observed.get(f.id)?.size??0)>=2))pass("evidenceValid");
    if(r.factors.length&&r.factors.every(f=>(observed.get(f.id)?.size??0)>0))pass("evidencePresent");
    if(late)limitations.push("POST_CUTOFF_EVIDENCE_NOT_CONSUMED");
    if(r.factors.some(f=>(observed.get(f.id)?.size??0)<2))limitations.push("INDEPENDENT_SUBSTANTIVE_SUPPORT_INCOMPLETE");
    const h=auth(x.humanReview,trust.reviewKey);
    if(signed(x.humanReview))reviewDigest=digest(x.humanReview);
    if(review(h,r,requestDigest)&&reviewDigest===trust.expectedReviewDigest){
      if(h.reviewable)pass("outputReviewable");else deny("outputReviewable",F.REVIEWABILITY_INVALID);
      if(h.available)pass("reviewAvailable");else hold("reviewAvailable",F.HUMAN_REVIEW_REQUIRED);
    }else limitations.push("HUMAN_REVIEW_UNVERIFIED");
    const a=auth(x.audit,trust.auditKey);
    if(signed(x.audit))auditDigest=digest(x.audit);
    if(policyDigest&&reviewDigest&&auditDigest===trust.expectedAuditDigest&&audit(a,r,requestDigest,policyDigest,reviewDigest,registryDigest,evidenceDigests))pass("auditValid");
    else limitations.push("AUDIT_UNVERIFIED_OR_STALE");
  }catch{limitations.push("MALFORMED_INPUT_OR_UNAVAILABLE_TRUST");}
  // Exceptions may never leave a partially evaluated all-valid state.
  if(limitations.includes("MALFORMED_INPUT_OR_UNAVAILABLE_TRUST"))hold("auditValid",F.AUDIT_INVALID);
  const proof=dischargeLEProfile(Object.fromEntries(guardIds.map(g=>[g,LE_PROOF_OBLIGATIONS[g].map(o=>rows.get(o)!)])));
  const guards:LEGuardResult[]=proof.guards.map(g=>{
    if(g.status===Status.VALID)return {guard:g.guard,status:Status.VALID};
    const r=(g.status===Status.INVALID?g.failed:g.indeterminate).find(x=>x.status===g.status);
    return {guard:g.guard,status:g.status,failure:r&&r.status!==Status.VALID?r.failure:fallback[g.guard]};
  });
  if(!validateGuardProofConsistency(guards,proof).consistent)throw Error("LE_INTERNAL_PROOF_MISMATCH");
  const status=proof.status;
  const support=[...supportMap].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([factorId,refs])=>({
    factorId,origins:[...new Set(refs.map(r=>r.originId))].sort(),receipts:refs.sort((a,b)=>a.receiptId<b.receiptId?-1:a.receiptId>b.receiptId?1:0)
  }));
  const packet={schema:LE_BOUND_REVIEW_SCHEMA,requestDigest,policyDigest,reviewDigest,auditDigest,registryDigest,evidenceDigests,support,proof,guards,status,
    disposition:status===Status.VALID?LEOutputDisposition.REVIEW:status===Status.INVALID?LEOutputDisposition.REJECT:LEOutputDisposition.HOLD,
    authorization:"NOT_AUTHORIZED" as const,limitations:[...limitations,"NARROW_AUTHENTICATED_REVIEW_POLICY_ONLY","SOURCE_AND_AUTHORITY_TRUST_EXTERNALLY_PROVISIONED"]};
  return freeze({...packet,resultDigest:digest(packet)});
}
/** Replay from independent inputs and trust, not from submitted proof summaries. */
export function verifyLEBoundReview(candidate:unknown,input:LEBoundReviewInput,trust:LEReviewTrust):boolean{
  try{return canonicalize(snapshot(candidate))===canonicalize(qualifyLEReview(input,trust));}catch{return false;}
}
