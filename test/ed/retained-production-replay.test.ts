import {it,expect} from "vitest";
import {readFileSync} from "node:fs";

import {createPublicKey} from "node:crypto";
import {verifyProductionReviewHistory,type ProductionQAInput} from "../../src/profiles/ed/production-review-workflow.js";
import type {SignedAudit} from "../../src/validation/signed-audit.js";
const dir=new URL("./fixtures/retained-production/",import.meta.url);
it("independent process verifies retained signatures and replays exact inputs",()=>{
 const read=(n:string)=>JSON.parse(readFileSync(new URL(n,dir),"utf8"));
 const b=read("signed-audit-bundle.json") as {records:SignedAudit[];chainId:string};
 const t=read("retained-trust.json") as {chainId:string;expectedHead:string;length:number;lineagePublic:string;snapshotPublic:string};
 const inputs=read("synthetic-inputs.json") as ProductionQAInput[];
 const trust={chainId:t.chainId,expectedHead:t.expectedHead,lineageKey:createPublicKey(t.lineagePublic),snapshotKey:createPublicKey(t.snapshotPublic)};
 expect(b.chainId).toBe(t.chainId);expect(b.records).toHaveLength(t.length);
 expect(verifyProductionReviewHistory(b.records,inputs,trust)).toBe(true);
 expect(verifyProductionReviewHistory(b.records.slice(0,1),inputs.slice(0,1),trust)).toBe(false);
 expect(verifyProductionReviewHistory(b.records,[...inputs].reverse(),trust)).toBe(false);
 expect(verifyProductionReviewHistory(b.records,[inputs[0]!,{...inputs[1]!,previousReviewDigest:"f".repeat(64)}],trust)).toBe(false);
});
