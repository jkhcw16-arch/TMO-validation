import { afterEach, describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SqliteAuditRegistryAnchor } from "../../src/validation/sqlite-audit-registry-anchor";
import { createRegistryCheckpoint } from "../../src/validation/audit-registry-checkpoint";
import { digest } from "../../src/validation/canonical";

const authority = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const id = "synthetic-registry";
const dirs: string[] = [];
const stores = new Set<SqliteAuditRegistryAnchor>();
function open(path: string) {
  const store = new SqliteAuditRegistryAnchor(path, authority.publicKey);
  stores.add(store);
  return store;
}
function close(store: SqliteAuditRegistryAnchor) {
  store.close();
  stores.delete(store);
}
afterEach(() => {
  for (const store of stores) store.close();
  stores.clear();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "tmo-anchor-"));
  dirs.push(dir);
  const path = join(dir, "anchor.sqlite");
  const store = open(path);
  const a = createRegistryCheckpoint(authority.privateKey,id,0,digest("a"),null,1000);
  const b = createRegistryCheckpoint(authority.privateKey,id,1,digest("b"),digest(a),2000);
  return {path,store,a,b};
}
function sql(path: string, statement: string) {
  const db = new DatabaseSync(path);
  try { db.exec(statement); } finally { db.close(); }
}
describe("Persistent signed checkpoint anchor", () => {
  it("initializes authenticated genesis", () => {
    const {store,a} = fixture();
    expect(store.read(id,1000)).toBeNull();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000)).toEqual({
      status:"COMMITTED",checkpoint:{revision:0,head:digest(a),stateDigest:a.statement.stateDigest,timestamp:1000}
    });
  });
  it("advances and reconstructs after reopening", () => {
    const {store,path,a,b} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("COMMITTED");
    close(store);
    expect(open(path).read(id,3000)).toEqual({revision:1,head:digest(b),stateDigest:b.statement.stateDigest,timestamp:2000});
  });
  it("rejects replay and stale heads", () => {
    const {store,a,b} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("REJECTED");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("COMMITTED");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("REJECTED");
  });
  it("rejects competing forks across connections", () => {
    const {store,path,a,b} = fixture();
    const competing = open(path);
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    const fork = createRegistryCheckpoint(authority.privateKey,id,1,digest("fork"),digest(a),2000);
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("COMMITTED");
    expect(competing.advance(id,fork,digest(a),fork.statement.stateDigest,2000).status).toBe("REJECTED");
  });
  it("rejects unauthorized genesis", () => {
    const {store} = fixture();
    const a = createRegistryCheckpoint(other.privateKey,id,0,digest("a"),null,1000);
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("REJECTED");
    expect(store.read(id,1000)).toBeNull();
  });
  it("rejects missing genesis", () => {
    const {store,b} = fixture();
    expect(store.advance(id,b,null,b.statement.stateDigest,2000).status).toBe("REJECTED");
  });
  it("rejects mismatched registry and state digest", () => {
    const {store,a} = fixture();
    expect(store.advance("other",a,null,a.statement.stateDigest,1000).status).toBe("REJECTED");
    expect(store.advance(id,a,null,digest("wrong"),1000).status).toBe("REJECTED");
  });
  it("rejects mismatched timestamp", () => {
    const {store,a} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1001).status).toBe("REJECTED");
  });
  it("rejects unchanged state", () => {
    const {store,a} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    const b = createRegistryCheckpoint(authority.privateKey,id,1,a.statement.stateDigest,digest(a),2000);
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("REJECTED");
  });
  it("rejects malformed inputs", () => {
    const {store,a} = fixture();
    for (const input of [null,{},[],42]) expect(store.advance(id,input,null,a.statement.stateDigest,1000).status).toBe("REJECTED");
  });
  it("rolls back aborted inserts and permits reconciled retry", () => {
    const {store,path,a,b} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    sql(path,"CREATE TRIGGER fail_anchor BEFORE INSERT ON registry_anchor BEGIN SELECT RAISE(ABORT,'failure'); END;");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("UNCONFIRMED");
    expect(store.read(id,2000)?.head).toBe(digest(a));
    sql(path,"DROP TRIGGER fail_anchor;");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("COMMITTED");
  });
  it("rejects ignored inserts", () => {
    const {store,path,a} = fixture();
    sql(path,"CREATE TRIGGER ignore_anchor BEFORE INSERT ON registry_anchor BEGIN SELECT RAISE(IGNORE); END;");
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("UNCONFIRMED");
    expect(store.read(id,1000)).toBeNull();
  });
  it("rolls back corrupted precommit records", () => {
    const {store,path,a} = fixture();
    sql(path,"CREATE TRIGGER corrupt_anchor AFTER INSERT ON registry_anchor BEGIN UPDATE registry_anchor SET record='{}' WHERE registry_id=NEW.registry_id AND revision=NEW.revision; END;");
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("UNCONFIRMED");
    expect(store.read(id,1000)).toBeNull();
  });
  it("fails closed on corrupted stored history", () => {
    const {store,path,a,b} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    sql(path,"UPDATE registry_anchor SET record='{}';");
    expect(store.read(id,2000)).toBeNull();
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("UNCONFIRMED");
  });
  it("documents that deleting the anchor history defeats local freshness", () => {
    const {store,path,a,b} = fixture();
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("COMMITTED");
    expect(store.advance(id,b,digest(a),b.statement.stateDigest,2000).status).toBe("COMMITTED");
    sql(path,"DELETE FROM registry_anchor WHERE revision=1;");
    expect(store.read(id,3000)?.head).toBe(digest(a));
  });
  it("reports unconfirmed on closed storage", () => {
    const {store,a} = fixture();
    close(store);
    expect(store.advance(id,a,null,a.statement.stateDigest,1000).status).toBe("UNCONFIRMED");
  });
});
