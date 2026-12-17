import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createRegistryCheckpoint } from "../../src/validation/audit-registry-checkpoint";
import { verifyRegistryCheckpointChain } from "../../src/validation/audit-registry-checkpoint-chain";
import { digest } from "../../src/validation/canonical";

const authority = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const registryId = "synthetic-registry";
function fixture() {
  const a = createRegistryCheckpoint(authority.privateKey, registryId, 0, digest("a"), null, 1000);
  const b = createRegistryCheckpoint(authority.privateKey, registryId, 1, digest("b"), digest(a), 2000);
  const c = createRegistryCheckpoint(authority.privateKey, registryId, 2, digest("c"), digest(b), 3000);
  const trust = { registryId, authorityPublicKey: authority.publicKey, expectedHead: digest(c), expectedRevision: 2, expectedStateDigest: digest("c"), trustedAt: 4000 };
  return { a, b, c, records: [a, b, c], trust };
}
describe("Authenticated registry checkpoint lineage", () => {
  it("verifies continuous lineage", () => {
    const { records, trust } = fixture();
    expect(verifyRegistryCheckpointChain(records, trust)).toEqual({ status: "VERIFIED", head: trust.expectedHead, revision: 2, stateDigest: trust.expectedStateDigest, timestamp: 3000 });
  });
  it("verifies genesis alone against its trusted head", () => {
    const { a, trust } = fixture();
    expect(verifyRegistryCheckpointChain([a], { ...trust, expectedHead: digest(a), expectedRevision: 0, expectedStateDigest: a.statement.stateDigest }).status).toBe("VERIFIED");
  });
  it("supports JSON transport", () => {
    const { records, trust } = fixture();
    expect(verifyRegistryCheckpointChain(JSON.parse(JSON.stringify(records)), trust).status).toBe("VERIFIED");
  });
  it("returns immutable results", () => {
    const { records, trust } = fixture();
    expect(Object.isFrozen(verifyRegistryCheckpointChain(records, trust))).toBe(true);
  });
  it("rejects empty history", () => {
    const { trust } = fixture();
    expect(verifyRegistryCheckpointChain([], trust).status).toBe("REJECTED");
  });
  it("rejects truncation", () => {
    const { a, b, trust } = fixture();
    expect(verifyRegistryCheckpointChain([a,b], trust).status).toBe("REJECTED");
  });
  it("rejects missing intermediate revision even with adjusted length", () => {
    const { a, c, trust } = fixture();
    expect(verifyRegistryCheckpointChain([a,c], { ...trust, expectedRevision: 1 }).status).toBe("REJECTED");
  });
  it("rejects reordering", () => {
    const { a,b,c,trust } = fixture();
    expect(verifyRegistryCheckpointChain([b,a,c], trust).status).toBe("REJECTED");
  });
  it("rejects duplicated checkpoint", () => {
    const { a,b,trust } = fixture();
    expect(verifyRegistryCheckpointChain([a,b,b], trust).status).toBe("REJECTED");
  });
  it("rejects competing signed fork against trusted head", () => {
    const { a,b,trust } = fixture();
    const fork = createRegistryCheckpoint(authority.privateKey, registryId, 2, digest("fork"), digest(b), 3000);
    expect(verifyRegistryCheckpointChain([a,b,fork], { ...trust, expectedStateDigest: fork.statement.stateDigest }).status).toBe("REJECTED");
  });
  it("rejects wrong predecessor even with trusted final digest", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(authority.privateKey, registryId, 2, digest("c"), digest(a), 3000);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c) }).status).toBe("REJECTED");
  });
  it("rejects descending timestamps", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(authority.privateKey, registryId, 2, digest("c"), digest(b), 1999);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c) }).status).toBe("REJECTED");
  });
  it("permits equal timestamps", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(authority.privateKey, registryId, 2, digest("c"), digest(b), 2000);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c) }).status).toBe("VERIFIED");
  });
  it("rejects future timestamps", () => {
    const { records,trust } = fixture();
    expect(verifyRegistryCheckpointChain(records, { ...trust, trustedAt: 2999 }).status).toBe("REJECTED");
  });
  it("rejects unchanged consecutive state", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(authority.privateKey, registryId, 2, b.statement.stateDigest, digest(b), 3000);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c), expectedStateDigest: c.statement.stateDigest }).status).toBe("REJECTED");
  });
  it("rejects authority substitution", () => {
    const { records,trust } = fixture();
    expect(verifyRegistryCheckpointChain(records, { ...trust, authorityPublicKey: other.publicKey }).status).toBe("REJECTED");
  });
  it("rejects mixed authorities", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(other.privateKey, registryId, 2, digest("c"), digest(b), 3000);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c) }).status).toBe("REJECTED");
  });
  it("rejects mixed registry identities", () => {
    const { a,b,trust } = fixture();
    const c = createRegistryCheckpoint(authority.privateKey, "other", 2, digest("c"), digest(b), 3000);
    expect(verifyRegistryCheckpointChain([a,b,c], { ...trust, expectedHead: digest(c) }).status).toBe("REJECTED");
  });
  it("rejects wrong final state digest", () => {
    const { records,trust } = fixture();
    expect(verifyRegistryCheckpointChain(records, { ...trust, expectedStateDigest: digest("wrong") }).status).toBe("REJECTED");
  });
  it("rejects tampered signature", () => {
    const { a,b,c,trust } = fixture();
    const bad = { ...c, proof: { ...c.proof, signature: Buffer.alloc(64).toString("base64") } };
    expect(verifyRegistryCheckpointChain([a,b,bad], { ...trust, expectedHead: digest(bad) }).status).toBe("REJECTED");
  });
  it("rejects malformed histories", () => {
    const { trust } = fixture();
    for (const input of [null, {}, 42, [null], Array(3)]) expect(verifyRegistryCheckpointChain(input, trust).status).toBe("REJECTED");
  });
  it("rejects oversized history", () => {
    const { a,trust } = fixture();
    expect(verifyRegistryCheckpointChain(Array(1001).fill(a), { ...trust, expectedRevision: 1000 }).status).toBe("REJECTED");
  });
  it("documents that a stale trusted head permits stale history", () => {
    const { a,b,trust } = fixture();
    expect(verifyRegistryCheckpointChain([a,b], { ...trust, expectedRevision: 1, expectedHead: digest(b), expectedStateDigest: b.statement.stateDigest }).status).toBe("VERIFIED");
  });
});
