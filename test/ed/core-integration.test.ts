import {it,describe,expect} from "vitest";
import fc from "fast-check";
import {edProfile, type EDMatterGraph, type EDStageResult, type EDIntegratedStage,mapEDToLE,validateEDMatter} from "../../src/profiles/ed/index.js";
import {attachCoreDigest, asCoreAuditRef, asCoreEvaluationId,asCoreEvidenceRef,asCoreExplanationRef,
 CoreOutputStatus,verifyReviewReceipt} from "../../src/profiles/ed/core-contract.js";
const stages: readonly [EDIntegratedStage,string,string?][]=[
 ["preservation","PRESERVED","PRESERVE"],["collection","COLLECTED","COLLECT"],["processing","PROCESSED","PROCESS"],
 ["review","REVIEWED","REVIEW"],["privilege","VALID","REVIEW"],["redaction","REDACTED","REDACT"],
 ["analysis","ASSESSED","ANALYZE"],["requestResponse","RESPONDED"],["production","PRODUCED","PRODUCE"],["disposition","NOT_DISPOSED"]
];
const graph=():EDMatterGraph=>({matterId:"m",dataSourceIds:["source"],collectedItemIds:["item"],representationIds:["repr"],activeHoldResourceIds:[],
 stages:stages.map(([stage,status,authorizationAction]):EDStageResult=>({stage,status,matterId:"m",resourceIds:[stage],
 inputResourceIds:["source"],outputResourceIds:[stage],...(authorizationAction?{authorizationAction,authorizationStatus:"AUTHORIZED"}:{}),reasons:[],limitations:[]})),
 edToLeInputs:[{id:"item",type:"EDCollectedItem",matterId:"m",originId:"origin",representationRef:"repr",
 parentIds:["source"],sourceRecordIds:["record"],exceptionIds:[],status:"COLLECTED",occurredAt:"2026-12-19T12:00:00Z"}]});
const refs=["source","item","repr","origin","record",...stages.map(s=>s[0])];
const domain=()=>({matter:graph(),bindings:refs.map(r=>({domainRef:r,evidenceRef:r,assertionId:"a"}))});
const makeCore=(status=CoreOutputStatus.VALID,limited=false)=>attachCoreDigest({
 contract:"TMO_CORE_OUTPUT",contractVersion:"1.0.0",evaluationId:asCoreEvaluationId("eval-ed"),auditRef:asCoreAuditRef("audit-ed"),
 status,generatedAt:"2026-12-19T12:00:00Z",limitations:[],assertions:[{id:"a",kind:"OBSERVATION",statement:"Synthetic handling record",
 evidence:refs.map(asCoreEvidenceRef),confidence:limited?{status:"UNDETERMINED",reason:"pending"}:{status:"ESTABLISHED",basis:"EVIDENCE"},
 explanation:asCoreExplanationRef("explain-ed")}]});
describe("ED authoritative-core integration",()=>{
 it("complete linked structural review is ready but not evidentiary authentication",()=>{
   const d=domain(),core=makeCore(),r=edProfile.validate({core,domain:d});
   expect(r.status).toBe("VALID");expect(r.packet?.profileResult.disposition).toBe("REVIEW_READY");
   expect(r.packet?.profileResult.assessment?.edToLe.qualifications[0]?.evidence).toBe("INDETERMINATE");
   expect(r.packet?.assertions).toEqual(core.assertions);expect(r.packet?.coreAuditRef).toBe(core.auditRef);
   expect(verifyReviewReceipt(JSON.parse(JSON.stringify(r)),d)).toBe(true);
   expect(edProfile.validate({core,domain:d})).toEqual(r);
 });
 it("core indeterminate and limited assertions do not become a profile pass",()=>{
   for(const core of [makeCore(CoreOutputStatus.INDETERMINATE),makeCore(CoreOutputStatus.VALID,true)])
    expect(edProfile.validate({core,domain:domain()}).status).toBe("INDETERMINATE");
 });
 it("rejects invalid core and digest tampering",()=>{
   const d=domain(),c=makeCore();
   expect(edProfile.validate({core:makeCore(CoreOutputStatus.INVALID),domain:d}).packet).toBeNull();
   expect(edProfile.validate({core:{...c,generatedAt:"2026-12-19T13:00:00Z"},domain:d}).packet).toBeNull();
 });
 it("missing binding is indeterminate, forged binding invalid",()=>{
   const d=domain();d.bindings.pop();
   expect(edProfile.validate({core:makeCore(),domain:d}).status).toBe("INDETERMINATE");
   d.bindings.push({domainRef:"source",evidenceRef:"not-in-core",assertionId:"a"});
   expect(edProfile.validate({core:makeCore(),domain:d}).status).toBe("INVALID");
 });
 it("missing stages cannot become valid",()=>{
   const g=graph();expect(validateEDMatter({...g,stages:g.stages.slice(0,-1)}).status).toBe("INDETERMINATE");
 });
 it("invalid without free-text reasons still invalid",()=>{
   const g=graph();expect(validateEDMatter({...g,stages:g.stages.map(s=>s.stage==="analysis"?{...s,status:"INVALID"}:s)}).status).toBe("INVALID");
 });
 it("rejects cross-matter mapping and source representation identity collapse",()=>{
   const g=graph();expect(validateEDMatter({...g,edToLeInputs:g.edToLeInputs.map(i=>({...i,matterId:"other"}))}).status).toBe("INVALID");
   expect(validateEDMatter({...g,collectedItemIds:["source"]}).status).toBe("INVALID");
 });
 it("does not manufacture exact time from day-only or unzoned source",()=>{
   for(const occurredAt of ["2026-12-19","2026-12-19T12:00:00"]) {
    const result=mapEDToLE(graph().edToLeInputs.map(i=>({...i,occurredAt})));
    expect(result.temporalEntities).toEqual([]);expect(result.status).toBe("MAPPED_WITH_LIMITATIONS");
   }
 });
 it("unknown stage or authorization values never produce valid",()=>{
   fc.assert(fc.property(fc.integer({min:0,max:7}),fc.string(),(i,noise)=>{
    const g=graph(),name=stages.filter(s=>s[2])[i]![0];const status="UNRECOGNIZED_"+noise.replace(/PARTIAL|LIMITATION/g,"_");
    const altered={...g,stages:g.stages.map(s=>s.stage===name?{...s,status}:s)};
    const authAltered={...g,stages:g.stages.map(s=>s.stage===name&&s.authorizationAction?{...s,authorizationStatus:status}:s)};
    return validateEDMatter(altered).status==="INDETERMINATE" &&
      validateEDMatter(authAltered).status==="INDETERMINATE";
   }),{seed:20261219,numRuns:200});
 });
 it("invalid domain takes precedence over core uncertainty",()=>{
   const d=domain(),g=d.matter;
   const r=edProfile.validate({core:makeCore(CoreOutputStatus.INDETERMINATE),domain:{...d,matter:{...g,matterId:""}}});
   expect(r.status).toBe("INVALID");
 });
});
it("completed disposition without action-specific authorization is invalid",()=>{
 const g=graph();expect(validateEDMatter({...g,stages:g.stages.map(s=>s.stage==="disposition"?{...s,status:"DISPOSED"}:s)}).status).toBe("INVALID");
});
it("invalid calendar day and missing source origin do not gain precision or provenance",()=>{
 const result=mapEDToLE(graph().edToLeInputs.map(({originId,...i})=>({...i,occurredAt:"2026-02-30T12:00:00Z"})));
 expect(result.temporalEntities).toEqual([]);expect(result.status).toBe("MAPPED_WITH_LIMITATIONS");
 expect(result.sourceRecords[0]?.originId).toBeUndefined();
});
