import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { appendAudit } from "../../src/validation/audit-lineage";
import { digest } from "../../src/validation/canonical";
import { verifyAnchoredCheckpoint } from "../../src/validation/audit-trust-anchor";
import type { AuditCheckpoint, CheckpointStore } from "../../src/validation/audit-checkpoint";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const a = appendAudit("demo",0,null,1,privateKey);
const b = appendAudit("demo",1,a,2,privateKey);
const old = {length:1,head:digest(a)};
const latest = {length:2,head:digest(b)};
const local = (value: AuditCheckpoint | null): CheckpointStore => ({read:async()=>value,compareAndSet:async()=>false});
const anchor = {read:async()=>latest};
describe("independent trust anchor",()=>{
  it("accepts matching signed lineage",async()=>{
    expect(await verifyAnchoredCheckpoint([a,b],"demo",publicKey,local(latest),anchor)).toBe(true);
  });
  it("rejects restored older checkpoint and replay",async()=>{
    expect(await verifyAnchoredCheckpoint([a],"demo",publicKey,local(old),anchor)).toBe(false);
    expect(await verifyAnchoredCheckpoint([a,b],"demo",publicKey,local(old),anchor)).toBe(false);
  });
  it("rejects signed fork",async()=>{
    const fork=appendAudit("demo",1,a,3,privateKey);
    expect(await verifyAnchoredCheckpoint([a,fork],"demo",publicKey,local(latest),anchor)).toBe(false);
  });
  it("rejects missing anchor or local checkpoint",async()=>{
    expect(await verifyAnchoredCheckpoint([a,b],"demo",publicKey,local(latest),{read:async()=>null})).toBe(false);
    expect(await verifyAnchoredCheckpoint([a,b],"demo",publicKey,local(null),anchor)).toBe(false);
  });
  it("fails closed on anchor failure",async()=>{
    expect(await verifyAnchoredCheckpoint([a,b],"demo",publicKey,local(latest),{read:async()=>{throw Error("offline");}})).toBe(false);
  });
  it("rejects unrelated key",async()=>{
    expect(await verifyAnchoredCheckpoint([a,b],"demo",generateKeyPairSync("ed25519").publicKey,local(latest),anchor)).toBe(false);
  });
});
