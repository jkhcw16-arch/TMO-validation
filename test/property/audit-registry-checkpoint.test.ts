import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createRegistryCheckpoint, verifyRegistryCheckpoint, AUDIT_REGISTRY_CHECKPOINT_SCHEMA } from "../../src/validation/audit-registry-checkpoint";
import { digest } from "../../src/validation/canonical";
import { signAudit } from "../../src/validation/signed-audit";

const authority = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const stateDigest = digest({ synthetic: true });
function fixture(revision = 0) {
  const previousCheckpointDigest = revision === 0 ? null : digest("previous");
  const trust = { registryId: "synthetic-registry", revision, stateDigest, previousCheckpointDigest, trustedAt: 5000, authorityPublicKey: authority.publicKey };
  const checkpoint = createRegistryCheckpoint(authority.privateKey, trust.registryId, revision, stateDigest, previousCheckpointDigest, trust.trustedAt);
  return { trust, checkpoint };
}
describe("Signed registry checkpoints", () => {
  it("verifies genesis", () => {
    const { trust, checkpoint } = fixture();
    expect(checkpoint.statement.schema).toBe(AUDIT_REGISTRY_CHECKPOINT_SCHEMA);
    expect(verifyRegistryCheckpoint(checkpoint, trust).status).toBe("VERIFIED");
  });
  it("verifies successor", () => {
    const { trust, checkpoint } = fixture(1);
    expect(verifyRegistryCheckpoint(checkpoint, trust).status).toBe("VERIFIED");
  });
  it("binds canonical envelope digest", () => {
    const { trust, checkpoint } = fixture();
    const result = verifyRegistryCheckpoint(checkpoint, trust);
    if (result.status !== "VERIFIED") throw new Error(result.reason);
    expect(result.checkpointDigest).toBe(digest(checkpoint));
    expect(Object.isFrozen(result.statement)).toBe(true);
  });
  it("supports JSON transport", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint(JSON.parse(JSON.stringify(checkpoint)), trust).status).toBe("VERIFIED");
  });
  it("rejects genesis with predecessor", () => {
    expect(() => createRegistryCheckpoint(authority.privateKey, "registry", 0, stateDigest, digest("prior"), 5000)).toThrow();
  });
  it("rejects successor without predecessor", () => {
    expect(() => createRegistryCheckpoint(authority.privateKey, "registry", 1, stateDigest, null, 5000)).toThrow();
  });
  it("rejects invalid revision", () => {
    expect(() => createRegistryCheckpoint(authority.privateKey, "registry", -1, stateDigest, null, 5000)).toThrow();
  });
  it("rejects public signing key", () => {
    expect(() => createRegistryCheckpoint(authority.publicKey, "registry", 0, stateDigest, null, 5000)).toThrow();
  });
  it("rejects unsupported signing algorithm", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    expect(() => createRegistryCheckpoint(ec.privateKey, "registry", 0, stateDigest, null, 5000)).toThrow();
  });
  it("rejects authority substitution", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint(checkpoint, { ...trust, authorityPublicKey: other.publicKey }).status).toBe("REJECTED");
  });
  it("rejects private verification key", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint(checkpoint, { ...trust, authorityPublicKey: authority.privateKey }).status).toBe("REJECTED");
  });
  it("rejects mismatched trusted references", () => {
    const { trust, checkpoint } = fixture(1);
    for (const invalid of [
      { ...trust, registryId: "other" },
      { ...trust, revision: 2 },
      { ...trust, stateDigest: digest("other") },
      { ...trust, previousCheckpointDigest: digest("fork") },
      { ...trust, trustedAt: 5001 }
    ]) expect(verifyRegistryCheckpoint(checkpoint, invalid).status).toBe("REJECTED");
  });
  it("rejects stale genesis against successor reference", () => {
    expect(verifyRegistryCheckpoint(fixture().checkpoint, fixture(1).trust).status).toBe("REJECTED");
  });
  it("rejects tampered statement", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint({ ...checkpoint, statement: { ...checkpoint.statement, timestamp: 6000 } }, { ...trust, trustedAt: 6000 }).status).toBe("REJECTED");
  });
  it("rejects invalid signature", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint({ ...checkpoint, proof: { ...checkpoint.proof, signature: Buffer.alloc(64).toString("base64") } }, trust).status).toBe("REJECTED");
  });
  it("rejects valid signature over different payload", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint({ ...checkpoint, proof: signAudit({ unrelated: true }, authority.privateKey) }, trust).status).toBe("REJECTED");
  });
  it("rejects malformed envelopes", () => {
    const { trust } = fixture();
    for (const input of [null, {}, [], 42]) expect(verifyRegistryCheckpoint(input, trust).status).toBe("REJECTED");
  });
  it("rejects unexpected fields", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint({ ...checkpoint, extra: true }, trust).status).toBe("REJECTED");
  });
  it("rejects oversized payload", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint({ ...checkpoint, proof: { ...checkpoint.proof, payload: "A".repeat(1100000) } }, trust).status).toBe("REJECTED");
  });
  it("rejects accessors without invoking them", () => {
    const { trust, checkpoint } = fixture();
    let invoked = false;
    const input = { proof: checkpoint.proof, get statement() { invoked = true; return checkpoint.statement; } };
    expect(verifyRegistryCheckpoint(input, trust).status).toBe("REJECTED");
    expect(invoked).toBe(false);
  });
  it("rejects proxies without invoking traps", () => {
    const { trust, checkpoint } = fixture();
    let invoked = false;
    const input = new Proxy(checkpoint, { ownKeys(value) { invoked = true; return Reflect.ownKeys(value); } });
    expect(verifyRegistryCheckpoint(input, trust).status).toBe("REJECTED");
    expect(invoked).toBe(false);
  });
  it("documents that verification alone does not establish freshness", () => {
    const { trust, checkpoint } = fixture();
    expect(verifyRegistryCheckpoint(checkpoint, trust).status).toBe("VERIFIED");
    expect(verifyRegistryCheckpoint(checkpoint, trust).status).toBe("VERIFIED");
  });
});
