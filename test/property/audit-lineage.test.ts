import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { digest } from "../../src/validation/canonical";
import { appendAudit, verifyLineage } from "../../src/validation/audit-lineage";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const a = appendAudit("example", 0, null, { value: 1 }, privateKey);
const b = appendAudit("example", 1, a, { value: 2 }, privateKey);
const c = appendAudit("example", 2, b, { value: 3 }, privateKey);
const head = digest(c);
describe("signed audit lineage", () => {
  it("verifies a serialized chain", () => expect(verifyLineage(JSON.parse(JSON.stringify([a,b,c])), "example", publicKey, head)).toBe(true));
  it("rejects deletion and truncation", () => {
    for (const records of [[a,c],[a,b],[b,c],[]]) expect(verifyLineage(records,"example",publicKey,head)).toBe(false);
  });
  it("rejects reordering and replay", () => {
    for (const records of [[b,a,c],[a,a,b,c],[a,b,c,c]]) expect(verifyLineage(records,"example",publicKey,head)).toBe(false);
  });
  it("rejects tampering", () => expect(verifyLineage([a,{...b,payload:"{}"},c],"example",publicKey,head)).toBe(false));
  it("rejects wrong chain, key and head", () => {
    expect(verifyLineage([a,b,c],"other",publicKey,head)).toBe(false);
    expect(verifyLineage([a,b,c],"example",generateKeyPairSync("ed25519").publicKey,head)).toBe(false);
    expect(verifyLineage([a,b,c],"example",publicKey,digest(b))).toBe(false);
  });
  it("rejects invalid positions", () => {
    expect(() => appendAudit("example",1,null,{},privateKey)).toThrow();
    expect(() => appendAudit("example",-1,a,{},privateKey)).toThrow();
  });
});
