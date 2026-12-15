import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { digest } from "../../src/validation/canonical";
import { appendAudit } from "../../src/validation/audit-lineage";
import { advanceCheckpoint, type AuditCheckpoint, type CheckpointStore } from "../../src/validation/audit-checkpoint";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const a = appendAudit("demo",0,null,1,privateKey);
const b = appendAudit("demo",1,a,2,privateKey);
const fork = appendAudit("demo",0,null,9,privateKey);
const fork2 = appendAudit("demo",1,fork,10,privateKey);
function storage(): CheckpointStore {
  const values = new Map<string, AuditCheckpoint>();
  return {
    async read(id) { return values.get(id) ?? null; },
    async compareAndSet(id, expected, next) {
      const current = values.get(id) ?? null;
      if (JSON.stringify(current) !== JSON.stringify(expected)) return false;
      values.set(id,next); return true;
    }
  };
}
describe("audit checkpoint", () => {
  it("accepts genesis and extension", async () => {
    const s = storage();
    expect(await advanceCheckpoint([a],"demo",publicKey,digest(a),s)).toBe(true);
    expect(await advanceCheckpoint([a,b],"demo",publicKey,digest(b),s)).toBe(true);
  });
  it("rejects replay and rollback", async () => {
    const s = storage();
    expect(await advanceCheckpoint([a,b],"demo",publicKey,digest(b),s)).toBe(true);
    expect(await advanceCheckpoint([a,b],"demo",publicKey,digest(b),s)).toBe(false);
    expect(await advanceCheckpoint([a],"demo",publicKey,digest(a),s)).toBe(false);
  });
  it("rejects a validly signed fork", async () => {
    const s = storage();
    await advanceCheckpoint([a],"demo",publicKey,digest(a),s);
    expect(await advanceCheckpoint([fork,fork2],"demo",publicKey,digest(fork2),s)).toBe(false);
  });
  it("allows only one concurrent checkpoint update", async () => {
    const s = storage();
    const results = await Promise.all([advanceCheckpoint([a],"demo",publicKey,digest(a),s),advanceCheckpoint([a],"demo",publicKey,digest(a),s)]);
    expect(results.filter(Boolean)).toHaveLength(1);
  });
  it("fails closed on storage failure", async () => {
    const s = storage();
    s.read = async () => { throw new Error("unavailable"); };
    expect(await advanceCheckpoint([a],"demo",publicKey,digest(a),s)).toBe(false);
  });
  it("rejects invalid trusted head", async () => {
    expect(await advanceCheckpoint([a],"demo",publicKey,digest(b),storage())).toBe(false);
  });
});
