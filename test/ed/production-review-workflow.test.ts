import { describe,it,expect } from "vitest";
import { createHash,generateKeyPairSync } from "node:crypto";
import { mkdtempSync,rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { evaluateProductionQA, compareProductionRevisions,verifyProductionReviewHistory,type ProductionQAInput } from "../../src/profiles/ed/production-review-workflow.js";
import { digest } from "../../src/validation/canonical.js";
import { appendAudit } from "../../src/validation/audit-lineage.js";
import { signSnapshot } from "../../src/validation/signed-snapshot-audit.js";
import { SqliteAuditHistory } from "../../src/validation/sqlite-audit-history.js";
import { AuditRuntimeWriter } from "../../src/validation/audit-runtime-writer.js";
import { AuditRuntime } from "../../src/validation/audit-runtime.js";
import { verifyLineage } from "../../src/validation/audit-lineage.js";
const when="2026-12-24T10:00:00.000Z", cutoff="2026-12-24T11:00:00.000Z";
const artifact=(txt:string)=>({productionItemId:"prod-item",representationRef:"repr",base64:Buffer.from(txt).toString("base64"),sha256:createHash("sha256").update(txt).digest("hex")});
function fixture():ProductionQAInput{
 return {schema:"TMO_ED_PRODUCTION_REVIEW_V1",matterId:"matter-1",revisionId:"r1",previousReviewDigest:null,cutoff,
 production:{id:"production-1",matterId:"matter-1",producedBy:"producer",producedAt:when,authorizationId:"auth",requestId:"request-1",requestedForms:["PDF"],producedForms:["PDF"],itemIds:["prod-item"],manifestId:"manifest-1",sourceRefs:["source"],exceptionIds:[],completed:true},
 context:{matterId:"matter-1",collectedItemIds:["item","other-item"],representationRefs:["repr"],transformationRefs:[],redactionIds:[],sourceRecordIds:["source","reason-record"],exceptionIds:[],requestIds:["request-1"],
 authorizations:[{id:"auth",actorId:"producer",matterId:"matter-1",action:"PRODUCE",resourceIds:["production-1"],state:"AUTHORIZED"}],
 items:[{id:"prod-item",productionId:"production-1",collectedItemId:"item",representationRef:"repr",producedForm:"PDF",transformationRefs:[],redactionIds:[],batesStart:"TMO000001",batesEnd:"TMO000001",exceptionIds:[]}],
 manifests:[{id:"manifest-1",productionId:"production-1",itemIds:["prod-item"],createdAt:when}]},
 inventory:[{sourceItemId:"item",decision:"INCLUDED",sourceRecordId:"source",reason:"synthetic included"},{sourceItemId:"other-item",decision:"EXCLUDED",sourceRecordId:"reason-record",reason:"synthetic excluded by reviewer"}],
 artifacts:[artifact("synthetic bytes v1")]};
}
describe("ED production review using authoritative current Core and recovered ED evaluator",()=>{
 it("review-ready exact manifest/bytes; never operational authorization",()=>{const r=evaluateProductionQA(fixture());expect(r.status).toBe("VALID");expect(r.production.status).toBe("PRODUCED");expect(r.authorization).toBe("NOT_AUTHORIZED");expect(r.core.contractVersion).toBe("1.0.0");expect(evaluateProductionQA(fixture())).toEqual(r)});
 it("unknown source coverage holds",()=>{const x=fixture();expect(evaluateProductionQA({...x,inventory:x.inventory.slice(0,1)}).status).toBe("INDETERMINATE")});
 it("unobserved artifact holds rather than inferring checksum",()=>expect(evaluateProductionQA({...fixture(),artifacts:[]}).disposition).toBe("HOLD_FOR_REVIEW"));
 it("wrong content digest rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,artifacts:[{...x.artifacts[0]!,sha256:"0".repeat(64)}]}).status).toBe("INVALID")});
 it("wrong production authorization rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,context:{...x.context,authorizations:[{...x.context.authorizations[0]!,state:"REVOKED"}]}}).status).toBe("INVALID")});
 it("missing manifest membership rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,context:{...x.context,manifests:[{...x.context.manifests[0]!,itemIds:[]}]}}).status).toBe("INVALID")});
 it("cross matter rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,context:{...x.context,matterId:"other"}}).status).toBe("INVALID")});
 it("duplicate decisions reject",()=>{const x=fixture();expect(evaluateProductionQA({...x,inventory:[...x.inventory,x.inventory[0]!]}).status).toBe("INVALID")});
 it("excluded item actually produced rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,inventory:[{...x.inventory[0]!,decision:"EXCLUDED"},x.inventory[1]!]}).status).toBe("INVALID")});
 it("later captured production remains unresolved",()=>{const x=fixture();expect(evaluateProductionQA({...x,production:{...x.production,producedAt:"2026-12-24T12:00:00.000Z"}}).status).toBe("INDETERMINATE")});
 it("requested form difference holds",()=>{const x=fixture();expect(evaluateProductionQA({...x,production:{...x.production,requestedForms:["NATIVE"]}}).status).toBe("INDETERMINATE")});
 it("same Bates and different revised bytes are explicitly flagged",()=>{const x=fixture(),a=evaluateProductionQA(x),next={...x,revisionId:"r2",previousReviewDigest:a.reviewDigest,artifacts:[artifact("synthetic correction")]},b=evaluateProductionQA(next);expect(b.reviewDigest).not.toBe(a.reviewDigest);expect(compareProductionRevisions(x,next).revisions[0]).toMatchObject({change:"CONTENT_CHANGED",sameLocator:true});expect(evaluateProductionQA(x)).toEqual(a)});
 it("reversed Bates range rejects",()=>{const x=fixture();expect(evaluateProductionQA({...x,context:{...x.context,items:[{...x.context.items[0]!,batesEnd:"TMO000000"}]}}).status).toBe("INVALID")});
 it("unknown Bates range holds",()=>{const x=fixture();const {batesStart:_b,batesEnd:_e,...item}=x.context.items[0]!;expect(evaluateProductionQA({...x,context:{...x.context,items:[item]}}).status).toBe("INDETERMINATE")});
 it("overlapping Bates ranges reject",()=>{const x=fixture(),item={...x.context.items[0]!,id:"prod-item-2"};expect(evaluateProductionQA({...x,production:{...x.production,itemIds:["prod-item","prod-item-2"]},context:{...x.context,items:[...x.context.items,item],manifests:[{...x.context.manifests[0]!,itemIds:["prod-item","prod-item-2"]}]},artifacts:[...x.artifacts,{...x.artifacts[0]!,productionItemId:"prod-item-2"}]}).findings.some(f=>f.code==="BATES_RANGE_OVERLAP")).toBe(true)});

 it("rejects one signing key used for both lineage and snapshot despite valid signatures",()=>{
  const x=fixture(),result=evaluateProductionQA(x),key=generateKeyPairSync("ed25519"),chainId="same-key";
  const record=appendAudit(chainId,0,null,signSnapshot(result,key.privateKey),key.privateKey);
  expect(verifyProductionReviewHistory([record],[x],{chainId,expectedHead:digest(record),lineageKey:key.publicKey,snapshotKey:key.publicKey})).toBe(false);
 });
 it("persists exact ordered revision history and rejects truncation, change, wrong key",()=>{
  const p=mkdtempSync(join(tmpdir(),"ed-qa-")),db=join(p,"audit.sqlite");
  const line=generateKeyPairSync("ed25519"),snap=generateKeyPairSync("ed25519"),foreign=generateKeyPairSync("ed25519"),chainId="synthetic-ed-1";
  const x=fixture(),a=evaluateProductionQA(x),next={...x,revisionId:"r2",previousReviewDigest:a.reviewDigest,artifacts:[artifact("synthetic correction")]},b=evaluateProductionQA(next);
  const r0=appendAudit(chainId,0,null,signSnapshot(a,snap.privateKey),line.privateKey),r1=appendAudit(chainId,1,r0,signSnapshot(b,snap.privateKey),line.privateKey);
  const options={chainId,lineageKey:line.publicKey,snapshotKey:snap.publicKey};
  let store=new SqliteAuditHistory(db);
  try{
   const writer=new AuditRuntimeWriter(store);expect(writer.initialize(r0,{...options,expectedGenesisHead:digest(r0)}).status).toBe("COMMITTED");
   expect(writer.append(r1,{...options,expectedHead:digest(r0)}).status).toBe("COMMITTED");
   const head=digest(r1);store.close();store=new SqliteAuditHistory(db);
   const replay=new AuditRuntime(store).reconstruct({...options,expectedHead:head});
   expect(replay.status).toBe("VERIFIED");
   if(replay.status!=="VERIFIED")throw Error("replay failed");
   expect(replay.history.entries.map(e=>e.snapshot.value)).toEqual([a,b]);
   expect(verifyLineage([r0],chainId,line.publicKey,head)).toBe(false);
   expect(verifyLineage([r1,r0],chainId,line.publicKey,head)).toBe(false);
   expect(verifyLineage([r0,{...r1,payload:r1.payload+" "}],chainId,line.publicKey,head)).toBe(false);
   expect(verifyLineage([r0,r1],chainId,foreign.publicKey,head)).toBe(false);
   const trust={...options,expectedHead:head};
   expect(verifyProductionReviewHistory([r0,r1],[x,next],trust)).toBe(true);
   expect(verifyProductionReviewHistory([r0,r1],[next,x],trust)).toBe(false);
   const badNext={...next,previousReviewDigest:"0".repeat(64)};
   const badRecord=appendAudit(chainId,1,r0,signSnapshot(evaluateProductionQA(badNext),snap.privateKey),line.privateKey);
   expect(verifyProductionReviewHistory([r0,badRecord],[x,badNext],{...trust,expectedHead:digest(badRecord)})).toBe(false);
   expect(verifyProductionReviewHistory([r0,r1],[x,next],{...trust,expectedHead:digest(r0)})).toBe(false);

  }finally{store.close();rmSync(p,{force:true,recursive:true})}
 });
});
