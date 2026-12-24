import {it,describe,expect} from "vitest";
import fc from "fast-check";
import {caProfile,createCAProfile,type CAResource,type CAProfileInput,type CADoctrineComponent,type LEQualifiedSnapshot} from "../../src/profiles/ca/index.js";
import {attachCoreDigest,CoreOutputStatus,asCoreEvidenceRef,asCoreEvaluationId,asCoreAuditRef} from "../../src/profiles/ca/core-contract.js";
const base={derivationId:"d",auditRef:"a"};
const rows:CAResource[]=[
 {...base,id:"provision",type:"CAConstitutionalProvision",article:null,amendment:"X",section:null,clause:null,sourceRef:"text"},
 {...base,id:"issue",type:"CAIssue",question:"Synthetic question",provisionIds:["provision"],claimIds:[]},
 {...base,id:"authority",type:"CAAuthority",authorityType:"SUPREME_COURT_PRECEDENT",citation:"Synthetic authority",sourceRef:"authority-source",jurisdiction:"test",bindingStatus:"BINDING",currentStatus:"CONTROLLING",leEvidenceIds:[]},
 {...base,id:"doctrine",type:"CADoctrine",name:"Synthetic rule",provisionIds:["provision"],authorityIds:["authority"],elementIds:["element"],exceptionIds:[]},
 {...base,id:"application",type:"CAApplication",issueId:"issue",doctrineId:"doctrine",standardOfReviewId:null,propositionIds:["prop"],factQualificationIds:["fq"],epistemicAssessmentIds:["ea"],authorityIds:["authority"],supportingArgumentIds:[],counterargumentIds:[]}
];
const components:CADoctrineComponent[]=[{...base,id:"element",doctrineId:"doctrine",kind:"ELEMENT",name:"Synthetic element",description:"Synthetic component",authorityIds:["authority"],precedentIds:[]}];
const refs=["text","authority-source","prop","fq","ea"];
const core=(ref=refs)=>attachCoreDigest({contract:"TMO_CORE_OUTPUT",contractVersion:"1.0.0",evaluationId:asCoreEvaluationId("probe"),auditRef:asCoreAuditRef("probe-audit"),status:CoreOutputStatus.VALID,generatedAt:"2026-12-24T12:00:00.000Z",limitations:[],assertions:[{id:"a",kind:"OBSERVATION",statement:"Synthetic refs only",evidence:ref.map(asCoreEvidenceRef),confidence:{status:"ESTABLISHED",basis:"EVIDENCE"}}]});
const domain=(resources=rows,r=refs):CAProfileInput=>({resources,bindings:r.map(x=>({domainRef:x,evidenceRef:x,assertionId:"a"})),doctrineComponents:components});
const run=(resources=rows,r=refs)=>caProfile.validate({core:core(r),domain:domain(resources,r)});
describe("CA checks require fail-closed typed graph and trusted LE qualification",()=>{
 it("a complete structural graph remains HOLD without actual trusted qualification",()=>{const r=run();expect(r.status).toBe("INDETERMINATE");expect(r.packet?.profileResult.assessment?.holds).toContain("LE_AUTHENTICATED_QUALIFICATION_REQUIRED")});
 it("rejects out-of-domain authority enums under runtime cast",()=>fc.assert(fc.property(fc.string().filter(s=>!["CONTROLLING","LIMITED","DISTINGUISHED","SUPERSEDED","OVERRULED","INDETERMINATE"].includes(s)),status=>{
  return run(rows.map(r=>r.type==="CAAuthority"?{...r,currentStatus:status}:r) as CAResource[]).status==="INVALID";
 }),{seed:20261224,numRuns:200}));
 it.each(["OVERRULED","SUPERSEDED"] as const)("rejects %s authority used as unqualified current support",currentStatus=>{
  expect(run(rows.map(r=>r.type==="CAAuthority"?{...r,currentStatus}:r)).status).toBe("INVALID");
 });
 it("rejects dangling doctrine authority",()=>expect(run(rows.map(r=>r.type==="CADoctrine"?{...r,authorityIds:["missing"]}:r)).status).toBe("INVALID"));
 it("rejects missing fact qualification even if epistemic record remains",()=>expect(run(rows.map(r=>r.type==="CAApplication"?{...r,factQualificationIds:[]}:r),refs.filter(x=>x!=="fq")).status).toBe("INVALID"));
 it("holds absent doctrine registry, rejects explicit empty or orphan component registry",()=>{
  const x=domain(),c=core();const {doctrineComponents:_,...without}=x;
  expect(caProfile.validate({core:c,domain:without}).packet?.profileResult.assessment?.holds).toContain("CA_DOCTRINE_COMPONENTS_UNRESOLVED");
  expect(caProfile.validate({core:c,domain:{...x,doctrineComponents:[]}}).status).toBe("INVALID");
  expect(caProfile.validate({core:c,domain:{...x,doctrineComponents:[{...components[0]!,doctrineId:"other"}]}}).status).toBe("INVALID");
 });
 it("rejects duplicate qualification and doctrine references through deep validators",()=>{
  expect(run(rows.map(r=>r.type==="CAApplication"?{...r,factQualificationIds:["fq","fq"]}:r)).status).toBe("INVALID");
  expect(run(rows.map(r=>r.type==="CADoctrine"?{...r,elementIds:["element","element"]}:r)).status).toBe("INVALID");
 });
 it("request-supplied authenticated flag and references never grant a pass",()=>{
  const qualifiedLE={matterId:"matter",cutoff:"2026-12-24T12:00:00.000Z",chainId:"le",recordDigest:"a".repeat(64)};
  const forged={...domain(),qualifiedLE,authenticated:true} as CAProfileInput;
  expect(caProfile.validate({core:core(),domain:forged}).status).toBe("INDETERMINATE");
  expect(createCAProfile(()=>null).validate({core:core(),domain:{...domain(),qualifiedLE}}).status).toBe("INDETERMINATE");
 });
 it("valid structural CA application with externally verified exact LE predicate record remains REVIEW only",()=>{
  // Resolver is a trusted dependency in unit tests. The independent runtime test separately
  // verifies actual Ed25519 lineage and snapshot before implementing this callback.
  const c=core(),qualifiedLE={matterId:"matter",cutoff:"2026-12-24T12:00:00.000Z",chainId:"le",recordDigest:"a".repeat(64)};
  const snapshot:LEQualifiedSnapshot={schema:"TMO_LE_CA_HANDOFF_V1",matterId:qualifiedLE.matterId,cutoff:qualifiedLE.cutoff,
     coreEvaluationId:c.evaluationId,coreAuditRef:c.auditRef,coreDigest:c.digest,predicates:[
      {id:"prop",kind:"PROPOSITION",propositionId:"prop",status:"VALID"},
      {id:"fq",kind:"FACT_QUALIFICATION",propositionId:"prop",status:"VALID"},
      {id:"ea",kind:"EPISTEMIC_ASSESSMENT",propositionId:"prop",status:"VALID"}]};
  const lookup=(value:unknown=snapshot,trustedHead=qualifiedLE.recordDigest)=>createCAProfile(()=>({chainId:"le",trustedHead,recordDigest:qualifiedLE.recordDigest,snapshot:value}));
  const input={...domain(),qualifiedLE};
  const result=lookup().validate({core:c,domain:input});
  expect(result.status).toBe("VALID");expect(result.packet?.profileResult.scope).toBe("STRUCTURAL_REVIEW_ONLY");
  expect(result.packet?.profileResult.assessment?.authenticatedLE?.recordDigest).toBe(qualifiedLE.recordDigest);
  expect(lookup(snapshot,"b".repeat(64)).validate({core:c,domain:input}).status).toBe("INVALID");
  expect(lookup({...snapshot,matterId:"other"}).validate({core:c,domain:input}).status).toBe("INVALID");
  expect(lookup({...snapshot,coreDigest:"wrong"}).validate({core:c,domain:input}).status).toBe("INVALID");
  expect(lookup({...snapshot,predicates:snapshot.predicates.slice(0,2)}).validate({core:c,domain:input}).status).toBe("INDETERMINATE");
  expect(lookup({...snapshot,predicates:snapshot.predicates.map(p=>p.id==="fq"?{...p,kind:"EPISTEMIC_ASSESSMENT"}:p)}).validate({core:c,domain:input}).status).toBe("INVALID");
  expect(lookup({...snapshot,predicates:snapshot.predicates.map(p=>p.id==="fq"?{...p,status:"INVALID"}:p)}).validate({core:c,domain:input}).status).toBe("INVALID");
  expect(lookup({...snapshot,predicates:snapshot.predicates.map(p=>p.id==="ea"?{...p,status:"INDETERMINATE"}:p)}).validate({core:c,domain:input}).status).toBe("INDETERMINATE");
 });
});
