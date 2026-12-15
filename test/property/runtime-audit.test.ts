import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { signAudit, verifyAudit } from "../../src/validation/signed-audit";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
describe("runtime audit contract", () => {
  const a = signAudit({ input: [2, 3], result: 5 }, privateKey);
  it("verifies serialized records", () => expect(verifyAudit(JSON.parse(JSON.stringify(a)), publicKey)).toBe(true));
  it("is deterministic for equivalent records", () => expect(signAudit({ result: 5, input: [2, 3] }, privateKey)).toEqual(a));
  it("rejects tampering", () => {
    for (const bad of [{...a, payload: "{}"}, {...a, digest: "0".repeat(64)}, {...a, signature: ""}, {...a, version: "audit-v2"}, {...a, extra: true}, null]) expect(verifyAudit(bad, publicKey)).toBe(false);
  });
  it("rejects an unrelated key", () => expect(verifyAudit(a, generateKeyPairSync("ed25519").publicKey)).toBe(false));
  it("rejects invalid input and signing keys", () => {
    expect(() => signAudit({ value: Infinity }, privateKey)).toThrow();
    expect(() => signAudit({}, publicKey)).toThrow();
  });
});
