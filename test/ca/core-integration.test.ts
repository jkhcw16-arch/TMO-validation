import {it,describe,expect} from "vitest";
import fc from "fast-check";
import {readFileSync} from "node:fs";
import {caProfile,validateExigentReview,type CAProfileInput,type CAResource} from "../../src/profiles/ca/index.js";
import {attachCoreDigest, verifyReviewReceipt, type UnsignedCoreEnvelope, CoreOutputStatus,
  asCoreEvidenceRef,asCoreEvaluationId,asCoreAuditRef,asCoreExplanationRef} from "../../src/profiles/ca/core-contract.js";

const fixture=JSON.parse(readFileSync(new URL("./legacy/fixtures/exigent-circumstances-v1.fixture.json",import.meta.url),"utf8"));
const ids=fixture.resources.sourceRecords.map((s:{id:string})=>s.id as string);
function makeCore(refs:readonly string[],status=CoreOutputStatus.VALID,limited=false) {
  return attachCoreDigest({contract:"TMO_CORE_OUTPUT",contractVersion:"1.0.0",evaluationId:asCoreEvaluationId("eval-ca"),
    auditRef:asCoreAuditRef("audit-ca"),status,generatedAt:"2026-12-19T12:00:00Z",limitations:[],
    assertions:[{id:"assertion-ca",kind:"OBSERVATION",statement:"Synthetic fixture refs; not fact adjudication",
      evidence:refs.map(asCoreEvidenceRef),confidence:limited?{status:"LIMITED",reason:"unverified"}:{status:"ESTABLISHED",basis:"EVIDENCE"},
      explanation:asCoreExplanationRef("explain-ca")}] } satisfies UnsignedCoreEnvelope);
}
const bindings=(refs:readonly string[])=>refs.map(id=>({domainRef:id,evidenceRef:id,assertionId:"assertion-ca"}));
const domain=()=>({fixture:structuredClone(fixture),bindings:bindings(ids)});

describe("CA authoritative-core integration",()=>{
 it("retains historical fixture uncertainty despite valid digest and evidence links",()=>{
   const d=domain(),core=makeCore(ids);
   const r=validateExigentReview({core,domain:d});
   expect(r.status).toBe("INDETERMINATE");
   expect(r.packet?.profileResult.assessment?.audit.excludedRetroactiveEvidence).toEqual(["evt-post-entry"]);
   expect(r.packet?.coreAuditRef).toBe(core.auditRef);
   expect(r.packet?.explanationRefs).toEqual(["explain-ca"]);
   expect(r.packet?.assertions).toEqual(core.assertions);
   expect(verifyReviewReceipt(JSON.parse(JSON.stringify(r)),d)).toBe(true);
   expect(validateExigentReview({core,domain:d})).toEqual(r);
   expect(Object.isFrozen(r.packet?.assertions[0]?.evidence)).toBe(true);
 });
 it("rejects digest tampering, no fabricated audit receipt",()=>{
   const c=makeCore(ids);const r=validateExigentReview({core:{...c,auditRef:asCoreAuditRef("forged")},domain:domain()});
   expect(r).toMatchObject({status:"INVALID",packet:null,boundaryFailures:["DIGEST_MISMATCH"]});
 });
 it("rejects wrong core contract version",()=>{
   const c={...makeCore(ids),contractVersion:"2.0.0"} as unknown as ReturnType<typeof makeCore>;
   expect(validateExigentReview({core:c,domain:domain()}).boundaryFailures).toContain("UNSUPPORTED_VERSION");
 });
 it("retains indeterminate core and exact core receipt",()=>{
   const d=domain(),core=makeCore(ids,CoreOutputStatus.INDETERMINATE);
   const r=validateExigentReview({core,domain:d});expect(r.status).toBe("INDETERMINATE");
   expect(r.boundaryFailures).toContain("INDETERMINATE_CORE");
   expect(verifyReviewReceipt(r,d)).toBe(true);
 });
 it("rejects missing evidence substitution",()=>{
   const d=domain();d.bindings[0]={domainRef:ids[0]!,evidenceRef:ids[1]!,assertionId:"assertion-ca"};
   expect(validateExigentReview({core:makeCore(ids),domain:d}).status).toBe("INVALID");
 });
 it("missing binding remains held",()=>{
   const d=domain();d.bindings.pop();
   const r=validateExigentReview({core:makeCore(ids),domain:d});
   expect(r.status).toBe("INDETERMINATE");
   expect(r.packet?.profileResult.failures).toContain("MISSING_EVIDENCE_BINDING");
 });
 it("invalid domain overrides indeterminate core",()=>{
   const d=domain();d.fixture.unknownAsPass=true;
   const r=validateExigentReview({core:makeCore(ids,CoreOutputStatus.INDETERMINATE),domain:d});
   expect(r.status).toBe("INVALID");
   expect(r.packet?.profileResult.failures).toContain("LE-103_UNKNOWN_AS_PASS");
 });
 it("origin overclaim even without duplicated records is rejected",()=>{
   const d=domain();d.fixture.claimedIndependentEvidenceCount=999;
   expect(validateExigentReview({core:makeCore(ids),domain:d}).status).toBe("INVALID");
 });
 it("domain or receipt tampering invalidates checksum verification",()=>{
   const d=domain(),r=validateExigentReview({core:makeCore(ids),domain:d});
   const copy=JSON.parse(JSON.stringify(r));copy.packet.profileResult.scope="LEGAL_DECISION";
   expect(verifyReviewReceipt(copy,d)).toBe(false);
   expect(verifyReviewReceipt(r,{...d,bindings:[]})).toBe(false);
 });
 it("never elevates the synthetic fixture with random confidence and count",()=>{
   fc.assert(fc.property(fc.boolean(),fc.integer({min:0,max:3}),(limited,count)=>{
     const d=domain();d.fixture.claimedIndependentEvidenceCount=count;
     return validateExigentReview({core:makeCore(ids,CoreOutputStatus.VALID,limited),domain:d}).status==="INDETERMINATE";
   }),{seed:20261219,numRuns:200});
 });
 it("CA resource graph rejects unknown type and preserves empty graph uncertainty",()=>{
   const core=makeCore(ids);
   expect(caProfile.validate({core,domain:{resources:[],bindings:[]}}).status).toBe("INDETERMINATE");
   const invalid={resources:[{type:"FAKE",id:"x"} as unknown as CAResource],bindings:[]} satisfies CAProfileInput;
   expect(caProfile.validate({core,domain:invalid}).status).toBe("INVALID");
 });
});
const caBase={derivationId:"d",auditRef:"a"} as const;
const resources:CAResource[]=[
 {...caBase,id:"provision",type:"CAConstitutionalProvision",article:null,amendment:"X",section:null,clause:null,sourceRef:"text"},
 {...caBase,id:"issue",type:"CAIssue",question:"Synthetic question",provisionIds:["provision"],claimIds:[]},
 {...caBase,id:"authority",type:"CAAuthority",authorityType:"SUPREME_COURT_PRECEDENT",citation:"Synthetic example",sourceRef:"authority-source",jurisdiction:"test",bindingStatus:"BINDING",currentStatus:"CONTROLLING",leEvidenceIds:[]},
 {...caBase,id:"doctrine",type:"CADoctrine",name:"Synthetic rule",provisionIds:["provision"],authorityIds:["authority"],elementIds:["element"],exceptionIds:[]},
 {...caBase,id:"application",type:"CAApplication",issueId:"issue",doctrineId:"doctrine",standardOfReviewId:null,propositionIds:["prop"],factQualificationIds:["fq"],epistemicAssessmentIds:["ea"],authorityIds:["authority"],supportingArgumentIds:[],counterargumentIds:[]}
];
const graphRefs=["text","authority-source","prop","fq","ea"];
it("CA linked structural graph without doctrine components or trusted LE qualifies only for HOLD",()=>{
 const d={resources,bindings:bindings(graphRefs)},core=makeCore(graphRefs);
 const r=caProfile.validate({core,domain:d});
 expect(r.status).toBe("INDETERMINATE");expect(r.packet?.profileResult.scope).toBe("STRUCTURAL_REVIEW_ONLY");
 expect(r.packet?.profileResult.assessment?.holds).toContain("LE_AUTHENTICATED_QUALIFICATION_REQUIRED");
 expect(r.packet?.profileResult.assessment?.valid).toBe(true);expect(verifyReviewReceipt(r,d)).toBe(true);
});
it("CA conclusion is held even with a structurally valid application",()=>{
 const t:CAResource={...caBase,id:"conclusion",type:"CAConclusion",issueId:"issue",direction:"CONSTITUTIONAL",status:"SUPPORTED",
 controllingAuthorityIds:["authority"],supportingAuthorityIds:[],adverseAuthorityIds:[],applicationIds:["application"],limitationIds:[]};
 expect(caProfile.validate({core:makeCore(graphRefs),domain:{resources:[...resources,t],bindings:bindings(graphRefs)}}).status).toBe("INDETERMINATE");
});
