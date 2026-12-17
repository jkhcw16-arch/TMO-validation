import { afterEach, describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditKeyRegistry } from "../../src/validation/audit-key-registry";
import { captureAuditKeyRegistryState } from "../../src/validation/audit-key-registry-state";
import { createAuditKeyRevocation } from "../../src/validation/audit-key-revocation";
import { SqliteAuditKeyRegistry } from "../../src/validation/sqlite-audit-key-registry";
import { createAuditKeyRotation } from "../../src/validation/audit-key-rotation";

const admin = generateKeyPairSync("ed25519");
const target = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const dirs: string[] = [];
const stores = new Set<SqliteAuditKeyRegistry>();
function open(path: string) {
  const store = new SqliteAuditKeyRegistry(path);
  stores.add(store);
  return store;
}
function close(store: SqliteAuditKeyRegistry) {
  store.close();
  stores.delete(store);
}
afterEach(() => {
  for (const store of stores) store.close();
  stores.clear();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "tmo-revoke-"));
  dirs.push(dir);
  const path = join(dir, "registry.sqlite");
  const store = open(path);
  const registry = new AuditKeyRegistry();
  const entry = registry.register({ publicKey: target.publicKey, purpose: "LINEAGE", validFrom: 1000, validUntil: null });
  const genesis = captureAuditKeyRegistryState(registry);
  const trust = { registryId: "synthetic-registry", expectedRevision: 0, expectedDigest: genesis.digest, authorityPublicKey: admin.publicKey, trustedAt: 5000 };
  expect(store.initialize(trust.registryId, genesis, genesis.digest).status).toBe("COMMITTED");
  const revocation = createAuditKeyRevocation(admin.privateKey, trust.registryId, 0, genesis.digest, entry.keyId, 5000, "KEY_COMPROMISE");
  return { store, path, entry, trust, revocation, genesis };
}
function sql(path: string, statement: string) {
  const db = new DatabaseSync(path);
  try { db.exec(statement); } finally { db.close(); }
}
describe("Persistent administrative revocation", () => {
  it("commits and increments revision", () => {
    const { store, trust, revocation } = fixture();
    const result = store.revoke(revocation, trust);
    expect(result.status).toBe("COMMITTED");
    if (result.status !== "COMMITTED") throw new Error(result.reason);
    expect(result.revision).toBe(1);
    expect(result.digest).not.toBe(trust.expectedDigest);
  });
  it("persists revoked status and historical denial", () => {
    const { store, trust, revocation, entry } = fixture();
    const result = store.revoke(revocation, trust);
    if (result.status !== "COMMITTED") throw new Error(result.reason);
    const restored = store.restore(trust.registryId, result.revision, result.digest);
    if (restored.status !== "VERIFIED") throw new Error(restored.reason);
    expect(restored.registry.get(entry.keyId)?.status).toBe("REVOKED");
    expect(restored.registry.get(entry.keyId)?.revokedAt).toBe(5000);
    expect(restored.registry.resolveHistorical(entry.keyId, "LINEAGE", 2000).status).toBe("DENIED");
  });
  it("survives reopening and rejects replay", () => {
    const { store, path, trust, revocation } = fixture();
    const result = store.revoke(revocation, trust);
    if (result.status !== "COMMITTED") throw new Error(result.reason);
    close(store);
    const reopened = open(path);
    expect(reopened.restore(trust.registryId, result.revision, result.digest).status).toBe("VERIFIED");
    expect(reopened.revoke(revocation, trust).status).toBe("REJECTED");
    expect(reopened.revoke(revocation, { ...trust, expectedRevision: result.revision, expectedDigest: result.digest }).status).toBe("REJECTED");
  });
  it("rejects old trusted checkpoint after commit", () => {
    const { store, trust, revocation } = fixture();
    expect(store.revoke(revocation, trust).status).toBe("COMMITTED");
    expect(store.restore(trust.registryId, 0, trust.expectedDigest).status).toBe("UNVERIFIED");
  });
  it("rejects rotation by revoked key", () => {
    const { store, trust, revocation } = fixture();
    const result = store.revoke(revocation, trust);
    if (result.status !== "COMMITTED") throw new Error(result.reason);
    const rotation = createAuditKeyRotation(target.privateKey, other.privateKey, "LINEAGE", 6000, null);
    expect(store.rotate(trust.registryId, rotation, 6000, result.revision, result.digest).status).toBe("REJECTED");
  });
  it("rejects stale writes across connections", () => {
    const { store, path, trust, revocation } = fixture();
    const competing = open(path);
    expect(store.revoke(revocation, trust).status).toBe("COMMITTED");
    expect(competing.revoke(revocation, trust).status).toBe("REJECTED");
  });
  it("rejects unauthorized administrative key", () => {
    const { store, trust, revocation } = fixture();
    expect(store.revoke(revocation, { ...trust, authorityPublicKey: other.publicKey }).status).toBe("REJECTED");
    expect(store.readCheckpoint(trust.registryId)).toEqual({ revision: 0, digest: trust.expectedDigest });
  });
  it("rejects wrong registry, revision, digest and time", () => {
    const { store, trust, revocation } = fixture();
    for (const invalid of [
      { ...trust, registryId: "other" },
      { ...trust, expectedRevision: 1 },
      { ...trust, expectedDigest: "0".repeat(64) },
      { ...trust, trustedAt: 5001 }
    ]) expect(store.revoke(revocation, invalid).status).toBe("REJECTED");
    expect(store.readCheckpoint(trust.registryId)).toEqual({ revision: 0, digest: trust.expectedDigest });
  });
  it("rejects tampered statements", () => {
    const { store, trust, revocation } = fixture();
    expect(store.revoke({ ...revocation, statement: { ...revocation.statement, reason: "POLICY_VIOLATION" } }, trust).status).toBe("REJECTED");
  });
  it("rejects malformed input", () => {
    const { store, trust } = fixture();
    for (const input of [null, {}, [], 42]) expect(store.revoke(input, trust).status).toBe("REJECTED");
  });
  it("rolls back aborted updates and permits reconciled retry", () => {
    const { store, path, trust, revocation } = fixture();
    sql(path, "CREATE TRIGGER fail_revoke BEFORE UPDATE ON audit_key_registries BEGIN SELECT RAISE(ABORT, 'failure'); END;");
    expect(store.revoke(revocation, trust).status).toBe("UNCONFIRMED");
    expect(store.restore(trust.registryId, 0, trust.expectedDigest).status).toBe("VERIFIED");
    sql(path, "DROP TRIGGER fail_revoke;");
    expect(store.revoke(revocation, trust).status).toBe("COMMITTED");
  });
  it("rejects ignored updates", () => {
    const { store, path, trust, revocation } = fixture();
    sql(path, "CREATE TRIGGER ignore_revoke BEFORE UPDATE ON audit_key_registries BEGIN SELECT RAISE(IGNORE); END;");
    expect(store.revoke(revocation, trust).status).toBe("UNCONFIRMED");
    expect(store.readCheckpoint(trust.registryId)).toEqual({ revision: 0, digest: trust.expectedDigest });
  });
  it("rolls back corrupted persisted state", () => {
    const { store, path, trust, revocation } = fixture();
    sql(path, "CREATE TRIGGER corrupt_revoke AFTER UPDATE ON audit_key_registries BEGIN UPDATE audit_key_registries SET snapshot = '{}' WHERE registry_id = NEW.registry_id; END;");
    expect(store.revoke(revocation, trust).status).toBe("UNCONFIRMED");
    expect(store.restore(trust.registryId, 0, trust.expectedDigest).status).toBe("VERIFIED");
  });
  it("reports unconfirmed on closed storage", () => {
    const { store, trust, revocation } = fixture();
    close(store);
    expect(store.revoke(revocation, trust).status).toBe("UNCONFIRMED");
  });
});
