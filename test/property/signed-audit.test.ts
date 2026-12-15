import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { canonicalize, digest } from "../../src/validation/canonical";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const record = { schema: "synthetic-audit-v1", sequence: 1, input: { a: 2, b: 3 }, result: 5 };
const bytes = (value: unknown) => Buffer.from(canonicalize(value), "utf8");
const envelope = { record, digest: digest(record) };
const signature = sign(null, bytes(envelope), privateKey);
function authentic(value: typeof envelope, sig: Buffer) {
  return digest(value.record) === value.digest && verify(null, bytes(value), publicKey, sig);
}
describe("synthetic signed audit", () => {
  it("canonicalizes reordered fields identically", () => {
    expect(digest({ b: 3, a: 2 })).toBe(digest({ a: 2, b: 3 }));
  });
  it("verifies the serialized round trip", () => {
    expect(authentic(JSON.parse(JSON.stringify(envelope)), Buffer.from(signature.toString("base64"), "base64"))).toBe(true);
  });
  it("rejects changed record even with recomputed digest", () => {
    const changed = { ...record, result: 6 };
    expect(authentic({ record: changed, digest: digest(changed) }, signature)).toBe(false);
  });
  it("rejects changed digest", () => {
    expect(authentic({ ...envelope, digest: "0".repeat(64) }, signature)).toBe(false);
  });
  it("rejects corrupted signature and unrelated key", () => {
    const bad = Buffer.from(signature); bad.writeUInt8(bad.readUInt8(0) ^ 1, 0);
    expect(authentic(envelope, bad)).toBe(false);
    expect(verify(null, bytes(envelope), generateKeyPairSync("ed25519").publicKey, signature)).toBe(false);
  });
  it("replays synthetic arithmetic deterministically", () => {
    const restored = JSON.parse(JSON.stringify(envelope)) as typeof envelope;
    expect(authentic(restored, signature)).toBe(true);
    expect(restored.record.input.a + restored.record.input.b).toBe(restored.record.result);
  });
  it("rejects nonfinite canonical input", () => {
    expect(() => digest({ value: Infinity })).toThrow();
  });
});
