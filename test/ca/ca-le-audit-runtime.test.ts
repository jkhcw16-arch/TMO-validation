import {it,expect} from "vitest";
import {generateKeyPairSync} from "node:crypto";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import * as sdk from "../../src/validation/index.js";
import {createCAProfile,createLEAuditResolver,type CAProfileInput,type CAResource,type LEQualifiedSnapshot,type TrustedLECheckpoint} from "../../src/profiles/ca/index.js";
import {attachCoreDigest,CoreOutputStatus,asCoreEvidenceRef,asCoreAuditRef,asCoreEvaluationId} from "../../src/profiles/ca/core-contract.js";
it("actual authoritative SQLite runtime: authenticated latest LE qualification, scope, head, restart and wrong-key rejection",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"tmo-ca-le-")),db=join(dir,"le.sqlite"),line=generateKeyPairSync("ed25519"),snap=generateKeyPairSync("ed25519"),foreign=generateKeyPairSync("ed25519");
 const base={derivationId:"d",auditRef:"a"},refs=["text","authority-source","prop","fq","ea"];
 const core=attachCoreDigest({contract:"TMO_CORE_OUTPUT",contractVersion:"1.0.0",evaluationId:asCoreEvaluationId("ca-le-runtime"),auditRef:asCoreAuditRef("le-audit-ref"),status:CoreOutputStatus.VALID,generatedAt:"2026-12-24T12:00:00.000Z",limitations:[],assertions:[{id:"a",kind:"OBSERVATION",statement:"Synthetic linked predicates only",evidence:refs.map(asCoreEvidenceRef),confidence:{status:"ESTABLISHED",basis:"DERIVED"}}]});
 const cutoff=core.generatedAt,chainId="synthetic-le-ca-chain",matterId="synthetic-matter";
 const handoff:LEQualifiedSnapshot={schema:"TMO_LE_CA_HANDOFF_V1",matterId,cutoff,coreEvaluationId:core.evaluationId,coreAuditRef:core.auditRef,coreDigest:core.digest,
  predicates:[{id:"prop",kind:"PROPOSITION",propositionId:"prop",status:"VALID"},{id:"fq",kind:"FACT_QUALIFICATION",propositionId:"prop",status:"VALID"},{id:"ea",kind:"EPISTEMIC_ASSESSMENT",propositionId:"prop",status:"VALID"}]};
 const resources:CAResource[]=[
  {...base,id:"prov",type:"CAConstitutionalProvision",article:null,amendment:"X",section:null,clause:null,sourceRef:"text"},
  {...base,id:"issue",type:"CAIssue",question:"Synthetic question",provisionIds:["prov"],claimIds:[]},
  {...base,id:"authority",type:"CAAuthority",authorityType:"SUPREME_COURT_PRECEDENT",citation:"Synthetic example",sourceRef:"authority-source",jurisdiction:"test",bindingStatus:"BINDING",currentStatus:"CONTROLLING",leEvidenceIds:[]},
  {...base,id:"doctrine",type:"CADoctrine",name:"Synthetic rule",provisionIds:["prov"],authorityIds:["authority"],elementIds:["element"],exceptionIds:[]},
  {...base,id:"application",type:"CAApplication",issueId:"issue",doctrineId:"doctrine",standardOfReviewId:null,propositionIds:["prop"],factQualificationIds:["fq"],epistemicAssessmentIds:["ea"],authorityIds:["authority"],supportingArgumentIds:[],counterargumentIds:[]}
 ];
 const keys={lineageKey:line.publicKey,snapshotKey:snap.publicKey},first=sdk.appendAudit(chainId,0,null,sdk.signSnapshot(handoff,snap.privateKey),line.privateKey),head=sdk.digest(first);
 const req:CAProfileInput={resources,bindings:refs.map(id=>({domainRef:id,evidenceRef:id,assertionId:"a"})),doctrineComponents:[{...base,id:"element",doctrineId:"doctrine",kind:"ELEMENT",name:"Synthetic",description:"Synthetic",authorityIds:["authority"],precedentIds:[]}],qualifiedLE:{matterId,cutoff,chainId,recordDigest:head}};
 let store=new sdk.SqliteAuditHistory(db);
 let anchor:TrustedLECheckpoint={chainId,matterId,cutoff,expectedHead:head,length:1};
 const writer=new sdk.AuditRuntimeWriter(store);
 try{
  expect(writer.initialize(first,{chainId,...keys,expectedGenesisHead:head}).status).toBe("COMMITTED");
  const profile=()=>createCAProfile(createLEAuditResolver(new sdk.AuditRuntime(store),()=>anchor,keys));
  expect(profile().validate({core,domain:req}).status).toBe("VALID");
  let reads=0;
  const movingAnchor=()=>++reads===1?anchor:{...anchor,expectedHead:"0".repeat(64)};
  const moving=createCAProfile(createLEAuditResolver(new sdk.AuditRuntime(store),movingAnchor,keys));
  expect(moving.validate({core,domain:req}).status).toBe("INDETERMINATE");
  expect(profile().validate({core,domain:{...req,qualifiedLE:{...req.qualifiedLE!,matterId:"other"}}}).status).toBe("INDETERMINATE");
  expect(profile().validate({core,domain:{...req,qualifiedLE:{...req.qualifiedLE!,recordDigest:"0".repeat(64)}}}).status).toBe("INDETERMINATE");
  expect(createCAProfile(createLEAuditResolver(new sdk.AuditRuntime(store),()=>anchor,{...keys,snapshotKey:foreign.publicKey})).validate({core,domain:req}).status).toBe("INDETERMINATE");
  store.close();store=new sdk.SqliteAuditHistory(db);
  expect(profile().validate({core,domain:req}).status).toBe("VALID");
  const revoked={...handoff,predicates:handoff.predicates.map(p=>p.id==="fq"?{...p,status:"INDETERMINATE"}:p)};
  const second=sdk.appendAudit(chainId,1,first,sdk.signSnapshot(revoked,snap.privateKey),line.privateKey),newHead=sdk.digest(second);
  expect(new sdk.AuditRuntimeWriter(store).append(second,{chainId,...keys,expectedHead:head}).status).toBe("COMMITTED");
  // Stale anchor cannot authorize even though its historical signatures remain valid.
  expect(profile().validate({core,domain:req}).status).toBe("INDETERMINATE");
  anchor={...anchor,expectedHead:newHead,length:2};
  expect(profile().validate({core,domain:req}).status).toBe("INDETERMINATE");
  const held=profile().validate({core,domain:{...req,qualifiedLE:{...req.qualifiedLE!,recordDigest:newHead}}});
  expect(held.status).toBe("INDETERMINATE");expect(held.packet?.profileResult.assessment?.holds).toContain("LE_PREDICATE_INDETERMINATE");
 }finally{store.close();rmSync(dir,{recursive:true,force:true})}
});
