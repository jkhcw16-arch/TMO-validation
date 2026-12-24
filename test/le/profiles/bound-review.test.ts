import { createHash, generateKeyPairSync } from "node:crypto";
import { describe,it,expect } from "vitest";
import fc from "fast-check";
import { canonicalize,digest } from "../../../src/validation/canonical.js";
import { signAudit,type SignedAudit } from "../../../src/validation/signed-audit.js";
import { Status } from "../../../src/validation/result.js";
import { qualifyLEReview,verifyLEBoundReview,computeLEReviewRegistryDigest,LE_PROOF_OBLIGATIONS,dischargeLEProfile,proofValid,dischargeLEGuard,validateGuardProofConsistency,type LEGuardId,type LEProofPackage,type LEGuardResult,type LEReviewPolicy,type LEReviewRequest,type LEHumanReviewReceipt,type LEAuditReceipt,type LEEvidenceReceipt,type LEObservedEvidence,type LEBoundReviewInput,type LEReviewTrust } from "../../../src/profiles/le/index.js";
const kp=()=>generateKeyPairSync("ed25519"), pk=kp(), hk=kp(), ak=kp(), s1=kp(), s2=kp(), s3=kp();
const cutoff="2026-12-24T12:00:00.000Z",before="2026-12-24T10:00:00.000Z",after="2026-12-24T13:00:00.000Z";
const request:LEReviewRequest={schema:"TMO_LE_REVIEW_REQUEST_V1",matterId:"synthetic-matter",propositionId:"prop-1",purposeId:"review",actorId:"reviewer",role:"reviewer",action:"review",scope:"matter",cutoff,factors:[{id:"f1",valueDigest:digest("present")}],output:"INFORMATION"};
const policy:LEReviewPolicy={schema:"TMO_LE_REVIEW_POLICY_V1",matterId:request.matterId,propositionId:request.propositionId,purposeId:request.purposeId,actorId:request.actorId,role:request.role,action:request.action,scopes:[request.scope],validFrom:before,validThrough:after,factors:[{id:"f1",classification:"PERMITTED",relevant:true}]};
function receipt(i:number,overrides:Partial<LEEvidenceReceipt>={},value:unknown="present"):LEObservedEvidence {
 const source=[s1,s2,s3][i]!, sourceId="source-"+i;
 const record={schema:"TMO_LE_OBSERVED_FACT_V1",matterId:request.matterId,propositionId:request.propositionId,factorId:"f1",value};
 const bytes=Buffer.from(canonicalize(record));
 const r:LEEvidenceReceipt={schema:"TMO_LE_EVIDENCE_RECEIPT_V1",sourceId,receiptId:"receipt-"+i,matterId:request.matterId,propositionId:request.propositionId,factorId:"f1",valueDigest:digest(value),kind:"SUBSTANTIVE",artifactDigest:createHash("sha256").update(bytes).digest("hex"),observedAt:before,capturedAt:before,...overrides};
 return {receipt:signAudit(r,source.privateKey),observedBytesBase64:bytes.toString("base64")};
}
function ctx(opts:{request?:LEReviewRequest;policy?:LEReviewPolicy;evidence?:readonly LEObservedEvidence[];review?:Partial<LEHumanReviewReceipt>;audit?:Partial<LEAuditReceipt>;origins?:string[]}={}){
 const r=opts.request??request, p=signAudit(opts.policy??policy,pk.privateKey), evidence=opts.evidence??[receipt(0),receipt(1)];
 const h=signAudit({schema:"TMO_LE_HUMAN_REVIEW_V1",matterId:r.matterId,cutoff:r.cutoff,requestDigest:digest(r),available:true,reviewable:true,...opts.review},hk.privateKey);
 const registry={policyKey:pk.publicKey,reviewKey:hk.publicKey,auditKey:ak.publicKey,
 sources:[s1,s2,s3].map((key,i)=>({sourceId:"source-"+i,originId:opts.origins?.[i]??"origin-"+i,key:key.publicKey}))};
 const registryDigest=computeLEReviewRegistryDigest(registry);
 const a=signAudit({schema:"TMO_LE_REVIEW_AUDIT_V1",matterId:r.matterId,cutoff:r.cutoff,requestDigest:digest(r),policyDigest:digest(p),reviewDigest:digest(h),registryDigest,evidenceDigests:evidence.map(digest).sort(),...opts.audit},ak.privateKey);
 const trust:LEReviewTrust={...registry,expectedPolicyDigest:digest(p),expectedReviewDigest:digest(h),expectedAuditDigest:digest(a),expectedRegistryDigest:registryDigest};
 const input:LEBoundReviewInput={request:r,policy:p,evidence,humanReview:h,audit:a};
 return {input,trust};
}
const evaluate=(o:Parameters<typeof ctx>[0]={})=>{const c=ctx(o);return qualifyLEReview(c.input,c.trust)};
describe("authenticated evidence-bound LE review",()=>{
 it("derives all eight guards and nineteen obligations; does not authorize action",()=>{
  const c=ctx(),r=qualifyLEReview(c.input,c.trust);
  expect(r.status).toBe(Status.VALID);expect(r.disposition).toBe("REVIEW");expect(r.authorization).toBe("NOT_AUTHORIZED");
  expect(r.support[0]?.origins).toEqual(["origin-0","origin-1"]);expect(r.support[0]?.receipts.every(x=>x.artifactDigest.length===64)).toBe(true);
  expect(r.proof.guards).toHaveLength(8);expect(r.proof.guards.flatMap(g=>g.obligations)).toHaveLength(19);
  expect(validateGuardProofConsistency(r.guards,r.proof).consistent).toBe(true);
  expect(verifyLEBoundReview(JSON.parse(JSON.stringify(r)),c.input,c.trust)).toBe(true);expect(Object.isFrozen(r.proof.guards[0]!.obligations[0])).toBe(true);
 });
 it("hold on no substantive evidence, handling provenance only, one independent source, or common origin",()=>{
  for(const options of [{evidence:[]},{evidence:[receipt(0,{kind:"HANDLING"}),receipt(1,{kind:"HANDLING"})]},{evidence:[receipt(0)]},{origins:["common","common","other"]}]){
   const c=ctx(options),r=qualifyLEReview(c.input,c.trust);expect(r.disposition).toBe("HOLD");expect(r.authorization).toBe("NOT_AUTHORIZED");expect(verifyLEBoundReview(r,c.input,c.trust)).toBe(true);
  }
 });
 it("rejects substantive contradiction with actual observed bytes",()=>expect(evaluate({evidence:[receipt(0),receipt(1),receipt(2,{},"absent")]}).status).toBe(Status.INVALID));
 it("rejects modified or missing observed bytes despite genuine signed receipt",()=>{
  const e=receipt(0);for(const observedBytesBase64 of ["",Buffer.from("changed").toString("base64"),e.observedBytesBase64+"="]){
   expect(evaluate({evidence:[{...e,observedBytesBase64},receipt(1)]}).status).toBe(Status.INVALID);
  }
 });
 it("rejects signed semantic value digest that does not match parsed bytes",()=>expect(evaluate({evidence:[receipt(0,{valueDigest:digest("false value")}),receipt(1)]}).status).toBe(Status.INVALID));
 it("rejects cross-matter, proposition and factor receipts",()=>{
  for(const o of [{matterId:"other"},{propositionId:"other"},{factorId:"other"}])expect(evaluate({evidence:[receipt(0,o),receipt(1)]}).status).toBe(Status.INVALID);
 });
 it("post-cutoff evidence cannot qualify",()=>expect(evaluate({evidence:[receipt(0),receipt(1,{capturedAt:after})]}).disposition).toBe("HOLD"));
 it("signed policy missing/failed authentication cannot clear gates",()=>{
  const c=ctx();expect(qualifyLEReview(c.input,{...c.trust,expectedPolicyDigest:"0".repeat(64)}).disposition).toBe("HOLD");
  expect(qualifyLEReview({...c.input,policy:{...c.input.policy,payload:"{}"}},c.trust).disposition).toBe("HOLD");
 });
 it("rejects purpose/role/action/scope mismatch, holds on expired authority",()=>{
  for(const o of [{purposeId:"other"},{role:"other"},{action:"other"},{scope:"other"},{actorId:"other"}])expect(evaluate({request:{...request,...o}}).status).toBe(Status.INVALID);
  expect(evaluate({policy:{...policy,validThrough:before}}).disposition).toBe("HOLD");
 });
 it("rejects protected trait, prohibited proxy, irrelevant and duplicate factor; holds unknown policy",()=>{
  for(const classification of ["PROTECTED_TRAIT","PROHIBITED_PROXY"] as const)expect(evaluate({policy:{...policy,factors:[{id:"f1",classification,relevant:true}]}}).status).toBe(Status.INVALID);
  expect(evaluate({policy:{...policy,factors:[{id:"f1",classification:"PERMITTED",relevant:false}]}}).status).toBe(Status.INVALID);
  expect(evaluate({request:{...request,factors:[request.factors[0]!,request.factors[0]!]}}).status).toBe(Status.INVALID);
  expect(evaluate({policy:{...policy,factors:[]}}).disposition).toBe("HOLD");
 });
 it("never authorizes culpability, dangerousness or enforcement outputs",()=>{
  for(const output of ["GUILT","DANGEROUSNESS","ENFORCEMENT_ACTION"] as const){const r=evaluate({request:{...request,output}});expect(r.disposition).toBe("REJECT");expect(r.authorization).toBe("NOT_AUTHORIZED");}
 });
 it("human review must authenticate; unreviewable output rejected; unavailable review held",()=>{
  expect(evaluate({review:{reviewable:false}}).status).toBe(Status.INVALID);expect(evaluate({review:{available:false}}).disposition).toBe("HOLD");
  const c=ctx();expect(qualifyLEReview(c.input,{...c.trust,expectedReviewDigest:"0".repeat(64)}).disposition).toBe("HOLD");
 });
 it("requires independently pinned current audit and exact evidence set",()=>{
  const c=ctx();
  expect(qualifyLEReview(c.input,{...c.trust,expectedAuditDigest:"0".repeat(64)}).disposition).toBe("HOLD");
  expect(evaluate({audit:{evidenceDigests:[]}}).disposition).toBe("HOLD");
  expect(qualifyLEReview({...c.input,evidence:[...c.input.evidence,receipt(2)]},c.trust).disposition).toBe("HOLD");
  expect(qualifyLEReview(c.input,{...c.trust,auditKey:s3.publicKey}).disposition).toBe("HOLD");
 });
 it("old audit cannot be reinterpreted using relabeled origins or a different registry version",()=>{
  const c=ctx({origins:["common","common","other"]}),r=qualifyLEReview(c.input,c.trust);expect(r.disposition).toBe("HOLD");
  const changed={...c.trust,sources:c.trust.sources.map((s,i)=>({...s,originId:"new-"+i}))};
  expect(qualifyLEReview(c.input,changed).disposition).toBe("HOLD");
  const repinned={...changed,expectedRegistryDigest:computeLEReviewRegistryDigest(changed)};
  expect(qualifyLEReview(c.input,repinned).disposition).toBe("HOLD");
 });
 it("duplicate receipt and key reuse fail closed; forged proof cannot qualify via replay",()=>{
  expect(evaluate({evidence:[receipt(0),receipt(0),receipt(1)]}).status).toBe(Status.INVALID);
  const c=ctx();expect(qualifyLEReview(c.input,{...c.trust,sources:[...c.trust.sources,{sourceId:"alias",originId:"unrelated",key:s1.publicKey}]}).disposition).toBe("HOLD");
  const d=ctx({evidence:[]}),positive=qualifyLEReview(c.input,c.trust);
  expect(verifyLEBoundReview(positive,d.input,d.trust)).toBe(false);
  expect(verifyLEBoundReview({...positive,authorization:"AUTHORIZED"},c.input,c.trust)).toBe(false);
 });
 it("rejects attacker-held signing key even for fully formed evidence",()=>{
  const c=ctx(),e=receipt(0),alien=kp(),sealed:SignedAudit=signAudit(JSON.parse(e.receipt.payload),alien.privateKey);
  expect(evaluate({evidence:[{...e,receipt:sealed},receipt(1)]}).status).toBe(Status.INVALID);
  expect(qualifyLEReview(c.input,{...c.trust,reviewKey:pk.publicKey}).disposition).toBe("HOLD");
 });
 it("untrusted proxies/accessors and malformed envelopes fail closed",()=>{
  const c=ctx();let called=false;const proxy=new Proxy(c.input,{get(){called=true;throw Error("unexpected");}});
  expect(qualifyLEReview(proxy,c.trust).disposition).toBe("HOLD");expect(called).toBe(false);
  const hacked={...c.input};Object.defineProperty(hacked,"audit",{enumerable:true,get(){called=true;throw Error("unexpected");}});
  expect(qualifyLEReview(hacked,c.trust).disposition).toBe("HOLD");expect(called).toBe(false);
  expect(evaluate({request:{...request,factors:[]},evidence:[]}).disposition).toBe("HOLD");
 });
 it("order-independent evidence sets replay identically, but a changed value cannot",()=>{
  const c=ctx(),positive=qualifyLEReview(c.input,c.trust);
  expect(verifyLEBoundReview(positive,{...c.input,evidence:[...c.input.evidence].reverse()},c.trust)).toBe(true);
  const altered={...c.input,request:{...request,factors:[{id:"f1",valueDigest:digest("changed")}]}};
  expect(verifyLEBoundReview(positive,altered,c.trust)).toBe(false);
 });
 it("oversized, malformed and extra-field envelopes cannot become review-ready",()=>{
  const c=ctx(),e=receipt(0);
  expect(evaluate({evidence:[{...e,observedBytesBase64:Buffer.alloc(20000).toString("base64")},receipt(1)]}).status).toBe(Status.INVALID);
  expect(qualifyLEReview({...c.input,extra:true} as never,c.trust).disposition).toBe("HOLD");
  expect(qualifyLEReview({...c.input,audit:{...c.input.audit,signature:c.input.audit.signature.slice(0,-4)+"AAAA"}},c.trust).disposition).toBe("HOLD");
  expect(qualifyLEReview({...c.input,humanReview:{...c.input.humanReview,payload:"{}"}},c.trust).disposition).toBe("HOLD");
 });
 it("seeded selective receipt removal and independent origins cannot inflate qualification",()=>fc.assert(fc.property(fc.array(fc.boolean(),{minLength:3,maxLength:3}),fc.boolean(),(mask,shared)=>{
  const evidence=mask.flatMap((has,i)=>has?[receipt(i)]:[]);
  const r=evaluate({evidence,origins:shared?["a","a","a"]:["a","b","c"]});
  const n=mask.filter(Boolean).length;
  return (r.status===Status.VALID)===(n>=2&&!shared)&&r.authorization==="NOT_AUTHORIZED";
 }),{seed:20261224,numRuns:120}));
});
describe("legacy structural boundary",()=>{
 it("array subclasses with forged iteration cannot discharge and proxy rows never execute",()=>{
  const g="G_evidence",good=LE_PROOF_OBLIGATIONS[g].map(proofValid);
  class Forged extends Array<unknown>{[Symbol.iterator](){return good.values();}}
  const fake=new Forged(...good.map(()=>null));
  expect(dischargeLEGuard(g,fake as never).discharged).toBe(false);
  let called=false;const p=new Proxy(good[0]!,{get(){called=true;return "VALID";}});
  expect(dischargeLEGuard(g,[p,...good.slice(1)]).discharged).toBe(false);expect(called).toBe(false);
  const ids=Object.keys(LE_PROOF_OBLIGATIONS) as LEGuardId[];
  const pkg=Object.fromEntries(ids.map(g=>[g,LE_PROOF_OBLIGATIONS[g].map(proofValid)])) as LEProofPackage;
  const pr=dischargeLEProfile(pkg),runtime=ids.map(guard=>({guard,status:Status.VALID}) as LEGuardResult);
  expect(validateGuardProofConsistency(new Proxy(runtime,{}),pr).consistent).toBe(false);
 });
});
