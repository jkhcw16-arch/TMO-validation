import { createHash,generateKeyPairSync } from "node:crypto";
import { mkdtempSync,rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe,it,expect,afterEach } from "vitest";
import { canonicalize,digest } from "../../../src/validation/canonical.js";
import { signAudit } from "../../../src/validation/signed-audit.js";
import { appendAudit } from "../../../src/validation/audit-lineage.js";
import { signSnapshot } from "../../../src/validation/signed-snapshot-audit.js";
import { SqliteAuditHistory } from "../../../src/validation/sqlite-audit-history.js";
import { AuditRuntimeWriter } from "../../../src/validation/audit-runtime-writer.js";
import { SqliteCheckpointStore } from "../../../src/validation/sqlite-checkpoint.js";
import { advanceCheckpoint } from "../../../src/validation/audit-checkpoint.js";
import { computeLEReviewRegistryDigest,deriveLEProofContext,consumeLEContextProof,leProofCheckpointSnapshot,LE_CONTEXT_PROOF_SCHEMA,LE_PROFILE_VERSION,type LEContextProofTrust,type LEContextBoundProof,type LEReviewRequest,type LEReviewPolicy,type LEEvidenceReceipt,type LEObservedEvidence,type LEBoundReviewInput } from "../../../src/profiles/le/index.js";
const kp=()=>generateKeyPairSync("ed25519"),actor=kp(),policyKey=kp(),reviewKey=kp(),auditKey=kp(),l=kp(),s=kp(),sources=[kp(),kp()];
const cutoff="2026-12-24T12:00:00.000Z",issued="2026-12-24T12:01:00.000Z",now="2026-12-24T12:02:00.000Z",expires="2026-12-24T12:05:00.000Z",before="2026-12-24T11:00:00.000Z",after="2026-12-24T13:00:00.000Z";
const issuance={issuedAt:issued,expiresAt:expires,replayId:"a".repeat(32)};
const cleanup:(()=>void)[]=[];
afterEach(()=>{while(cleanup.length)cleanup.pop()!();});
function fixture(one=false){
 const request:LEReviewRequest={schema:"TMO_LE_REVIEW_REQUEST_V1",matterId:"matter-A",propositionId:"prop-A",purposeId:"professional-review",actorId:"actor-A",role:"reviewer",action:"review",scope:"matter",cutoff,factors:[{id:"f1",valueDigest:digest("present")}],output:"INFORMATION"};
 const p:LEReviewPolicy={schema:"TMO_LE_REVIEW_POLICY_V1",matterId:request.matterId,propositionId:request.propositionId,purposeId:request.purposeId,actorId:request.actorId,role:request.role,action:request.action,scopes:[request.scope],validFrom:before,validThrough:after,factors:[{id:"f1",classification:"PERMITTED",relevant:true}]};
 const policy=signAudit(p,policyKey.privateKey);
 const evidence:LEObservedEvidence[]=sources.slice(0,one?1:2).map((k,i)=>{
  const bytes=Buffer.from(canonicalize({schema:"TMO_LE_OBSERVED_FACT_V1",matterId:request.matterId,propositionId:request.propositionId,factorId:"f1",value:"present"}));
  const e:LEEvidenceReceipt={schema:"TMO_LE_EVIDENCE_RECEIPT_V1",sourceId:"source"+i,receiptId:"evidence"+i,matterId:request.matterId,propositionId:request.propositionId,factorId:"f1",valueDigest:digest("present"),kind:"SUBSTANTIVE",artifactDigest:createHash("sha256").update(bytes).digest("hex"),observedAt:before,capturedAt:before};
  return {receipt:signAudit(e,k.privateKey),observedBytesBase64:bytes.toString("base64")};
 });
 const humanReview=signAudit({schema:"TMO_LE_HUMAN_REVIEW_V1",matterId:request.matterId,cutoff,requestDigest:digest(request),available:true,reviewable:true},reviewKey.privateKey);
 const registry={policyKey:policyKey.publicKey,reviewKey:reviewKey.publicKey,auditKey:auditKey.publicKey,sources:sources.map((k,i)=>({sourceId:"source"+i,originId:"origin"+i,key:k.publicKey}))};
 const registryDigest=computeLEReviewRegistryDigest(registry);
 const audit=signAudit({schema:"TMO_LE_REVIEW_AUDIT_V1",matterId:request.matterId,cutoff,requestDigest:digest(request),policyDigest:digest(policy),reviewDigest:digest(humanReview),registryDigest,evidenceDigests:evidence.map(digest).sort()},auditKey.privateKey);
 const input:LEBoundReviewInput={request,policy,evidence,humanReview,audit};
 const root=mkdtempSync(join(tmpdir(),"tmo-le-proof-")),history=new SqliteAuditHistory(join(root,"history.sqlite")),checkpoint=new SqliteCheckpointStore(join(root,"anchor.sqlite")),replayStore=new SqliteCheckpointStore(join(root,"replay.sqlite"));
 cleanup.push(()=>rmSync(root,{recursive:true,force:true}),()=>history.close(),()=>checkpoint.close(),()=>replayStore.close());
 const trust:LEContextProofTrust={review:{...registry,expectedPolicyDigest:digest(policy),expectedReviewDigest:digest(humanReview),expectedAuditDigest:digest(audit),expectedRegistryDigest:registryDigest},
 actor:{grantId:"grant-A",actorId:request.actorId,actorKey:actor.publicKey,matterId:request.matterId,propositionId:request.propositionId,purposeId:request.purposeId,role:request.role,action:request.action,scope:request.scope,policyVersion:"policy-1",policyDigest:digest(policy),profileVersion:LE_PROFILE_VERSION,validFrom:before,validThrough:after},
 now:()=>now,maxLifetimeMs:300000,chainId:"matter-A-proof",history,lineageKey:l.publicKey,snapshotKey:s.publicKey,checkpoint,replayStore};
 return {input,trust,root,checkpoint,replayStore};
}
async function setup(){
 const f=fixture(),context=deriveLEProofContext(f.input,issuance,f.trust)!;
 expect(context).not.toBeNull();
 const record=appendAudit(f.trust.chainId,0,null,signSnapshot(leProofCheckpointSnapshot(context),s.privateKey),l.privateKey);
 const head=digest(record);
 expect(new AuditRuntimeWriter(f.trust.history).initialize(record,{chainId:f.trust.chainId,lineageKey:l.publicKey,snapshotKey:s.publicKey,expectedGenesisHead:head}).status).toBe("COMMITTED");
 expect(await advanceCheckpoint([record],f.trust.chainId,l.publicKey,head,f.checkpoint)).toBe(true);
 const proof:LEContextBoundProof={schema:LE_CONTEXT_PROOF_SCHEMA,context,checkpoint:{chainId:f.trust.chainId,length:1,head}};
 return {...f,record,proof,signed:signAudit(proof,actor.privateKey)};
}
const resign=(p:unknown)=>signAudit(p,actor.privateKey);
describe("authenticated context-bound proof contract V2",()=>{
 it("consumes only exact proof: all 19 obligations, 8 guards, two evidence IDs and no action authority",async()=>{
  const f=await setup();expect(f.proof.context.inputDigest).toBe(digest(f.input));expect(f.proof.context.obligations).toHaveLength(19);expect(f.proof.context.guards).toHaveLength(8);expect(f.proof.context.evidence.map(e=>e.receiptId)).toEqual(["evidence0","evidence1"]);
  const v=await consumeLEContextProof(f.signed,f.input,f.trust);expect(v.status).toBe("CONSUMED_FOR_REVIEW");expect(v.authorization).toBe("NOT_AUTHORIZED");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("REJECTED");
 });
 it.each([
  ["inputDigest","0".repeat(64)],["requestDigest","0".repeat(64)],["actorId","another"],["actorKeyDigest","0".repeat(64)],["grantId","another"],["grantDigest","0".repeat(64)],["role","other"],["action","other"],["scope","other"],["matterId","other"],["propositionId","other"],["purposeId","other"],["policyVersion","other"],["policyDigest","0".repeat(64)],["profileVersion","2.0.0"],["proofVersion","1.0.0"],["humanReviewDigest","0".repeat(64)],["reviewAuditDigest","0".repeat(64)],["registryDigest","0".repeat(64)],["reviewResultDigest","0".repeat(64)],["evidence",[]],["obligations",[]],["guards",[]]
 ])("rejects a genuinely actor-signed but independently mismatched %s",async(field,value)=>{
  const f=await setup();const forged=resign({...f.proof,context:{...f.proof.context,[field]:value}});
  expect((await consumeLEContextProof(forged,f.input,f.trust)).status).toBe("REJECTED");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("CONSUMED_FOR_REVIEW");
 });
 it("rejects proof with wrong signer, malformed signature or extra envelope fields",async()=>{
  const f=await setup();for(const sig of [signAudit(f.proof,policyKey.privateKey),{...f.signed,signature:"A".repeat(88)},{...f.signed,extra:true}]){
   expect((await consumeLEContextProof(sig,f.input,f.trust)).status).not.toBe("CONSUMED_FOR_REVIEW");
  }
 });
 it("checks each explicit evidence ID and obligation status, not merely count",async()=>{
  const f=await setup();for(const context of [{...f.proof.context,evidence:f.proof.context.evidence.map((e,i)=>i===0?{...e,receiptId:"changed"}:e)},{...f.proof.context,obligations:f.proof.context.obligations.map((o,i)=>i===0?{...o,obligation:"auditValid"}:o)},{...f.proof.context,obligations:f.proof.context.obligations.map((o,i)=>i===0?{...o,status:"INVALID"}:o)}]){
   expect((await consumeLEContextProof(resign({...f.proof,context}),f.input,f.trust)).status).toBe("REJECTED");
  }
 });
 it("does not accept authentic proof for changed input, altered bytes, or reordered evidence",async()=>{
  const f=await setup();for(const input of [{...f.input,request:{...f.input.request,scope:"other"}},{...f.input,evidence:[{...f.input.evidence[0]!,observedBytesBase64:"eA=="},f.input.evidence[1]!]},{...f.input,evidence:[...f.input.evidence].reverse()}]){
   expect((await consumeLEContextProof(f.signed,input,f.trust)).status).not.toBe("CONSUMED_FOR_REVIEW");
  }
 });
 it("rejects cross-matter or insufficient independent evidence before issuance",()=>{
  const f=fixture(true);expect(deriveLEProofContext(f.input,issuance,f.trust)).toBeNull();
  const g=fixture();expect(deriveLEProofContext(g.input,issuance,{...g.trust,actor:{...g.trust.actor,matterId:"other"}})).toBeNull();
 });
 it("checks trusted clock, issuance pre-cutoff/future, expiry boundary, lifetime and replay identifier",async()=>{
  const f=await setup();for(const times of [{issuedAt:before},{issuedAt:expires},{expiresAt:now},{expiresAt:after},{replayId:"not-a-nonce"}]){
   expect(deriveLEProofContext(f.input,{...issuance,...times},f.trust)).toBeNull();
  }
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,now:()=>expires})).status).toBe("HOLD");
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,maxLifetimeMs:1000})).status).toBe("HOLD");
 });
 it("requires an exact independent current checkpoint, not caller-provided head, length or chain",async()=>{
  const f=await setup();for(const checkpoint of [{...f.proof.checkpoint,head:"0".repeat(64)},{...f.proof.checkpoint,length:2},{...f.proof.checkpoint,chainId:"other"}]){
   expect((await consumeLEContextProof(resign({...f.proof,checkpoint}),f.input,f.trust)).status).not.toBe("CONSUMED_FOR_REVIEW");
  }
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,checkpoint:{read:async()=>null}})).status).toBe("HOLD");
 });
 it("rejects authenticated but unrelated checkpoint context",async()=>{
  const f=await setup(),r=appendAudit(f.trust.chainId,1,f.record,signSnapshot({schema:"unrelated"},s.privateKey),l.privateKey),head=digest(r);
  expect(new AuditRuntimeWriter(f.trust.history).append(r,{chainId:f.trust.chainId,lineageKey:l.publicKey,snapshotKey:s.publicKey,expectedHead:f.proof.checkpoint.head}).status).toBe("COMMITTED");
  expect(await advanceCheckpoint([f.record,r],f.trust.chainId,l.publicKey,head,f.checkpoint)).toBe(true);
  expect((await consumeLEContextProof(resign({...f.proof,checkpoint:{chainId:f.trust.chainId,length:2,head}}),f.input,f.trust)).status).toBe("HOLD");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("HOLD");
 });
 it("rejects actor/authority or lineage/signing role collapse",async()=>{
  const f=await setup();expect(deriveLEProofContext(f.input,issuance,{...f.trust,actor:{...f.trust.actor,actorKey:policyKey.publicKey}})).toBeNull();
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,snapshotKey:actor.publicKey})).status).toBe("HOLD");
 });
 it("atomic replay claim across separate SQLite connections allows only one",async()=>{
  const f=await setup(),other=new SqliteCheckpointStore(join(f.root,"replay.sqlite"));cleanup.push(()=>other.close());
  const result=await Promise.all([consumeLEContextProof(f.signed,f.input,f.trust),consumeLEContextProof(f.signed,f.input,{...f.trust,replayStore:other})]);
  expect(result.filter(v=>v.status==="CONSUMED_FOR_REVIEW")).toHaveLength(1);
  expect(result.filter(v=>v.status==="REJECTED")).toHaveLength(1);
 });
 it("reopen replay authority after consumption: duplicate never verifies",async()=>{
  const f=await setup();
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("CONSUMED_FOR_REVIEW");
  const reopened=new SqliteCheckpointStore(join(f.root,"replay.sqlite"));cleanup.push(()=>reopened.close());
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,replayStore:reopened})).status).toBe("REJECTED");
 });
 it("lost replay acknowledgement and unavailable checkpoint fail closed",async()=>{
  const f=await setup(),store=f.replayStore,uncertain={read:store.read.bind(store),compareAndSet:async(...args:Parameters<typeof store.compareAndSet>)=>{await store.compareAndSet(...args);throw Error("lost acknowledgement");}};
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,replayStore:uncertain})).status).toBe("HOLD");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("REJECTED");
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,checkpoint:{read:async()=>{throw Error("unavailable");}}})).status).toBe("HOLD");
 });
 it("checkpoint moving after redemption cannot release review eligibility",async()=>{
  const f=await setup();let reads=0;
  const checker={read:async()=>++reads<3?await f.checkpoint.read(f.trust.chainId):{length:2,head:"f".repeat(64)}};
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,checkpoint:checker})).status).toBe("HOLD");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("REJECTED");
 });
 it("trusted time or grant changes during checkpoint reads holds before claim",async()=>{
  const f=await setup();let current=now;
  const expiring={read:async()=>{current=expires;return f.checkpoint.read(f.trust.chainId);}};
  expect((await consumeLEContextProof(f.signed,f.input,{...f.trust,now:()=>current,checkpoint:expiring})).status).toBe("HOLD");
  let grant=f.trust.actor;
  const changing={...f.trust,get actor(){return grant;},checkpoint:{read:async()=>{grant={...grant,policyVersion:"revised"};return f.checkpoint.read(f.trust.chainId);}}};
  expect((await consumeLEContextProof(f.signed,f.input,changing)).status).toBe("HOLD");
  expect((await consumeLEContextProof(f.signed,f.input,f.trust)).status).toBe("CONSUMED_FOR_REVIEW");
 });
 it("array subclass and proxy input fail closed without invoking hostile traps",async()=>{
  const f=await setup();let trap=false;
  const e=new Proxy(f.input.evidence,{get(){trap=true;throw Error("trap");}});
  expect((await consumeLEContextProof(f.signed,{...f.input,evidence:e},f.trust)).status).toBe("HOLD");expect(trap).toBe(false);
  class Forged extends Array<LEObservedEvidence>{}
  expect(deriveLEProofContext({...f.input,evidence:new Forged(...f.input.evidence)},issuance,f.trust)).toBeNull();
 });
});
