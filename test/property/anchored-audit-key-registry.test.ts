import { afterEach, describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditKeyRegistry } from "../../src/validation/audit-key-registry";
import { captureAuditKeyRegistryState } from "../../src/validation/audit-key-registry-state";
import { SqliteAuditKeyRegistry } from "../../src/validation/sqlite-audit-key-registry";
import { SqliteAuditRegistryAnchor } from "../../src/validation/sqlite-audit-registry-anchor";
import { createRegistryCheckpoint } from "../../src/validation/audit-registry-checkpoint";
import { createAuditKeyRevocation } from "../../src/validation/audit-key-revocation";
import { restoreAnchoredAuditKeyRegistry } from "../../src/validation/anchored-audit-key-registry";
import { canonicalize, digest } from "../../src/validation/canonical";

const authority = generateKeyPairSync("ed25519");
const admin = generateKeyPairSync("ed25519");
const target = generateKeyPairSync("ed25519");
const id = "synthetic-registry";
const cleanup: (() => void)[] = [];
afterEach(() => { for (const fn of cleanup.splice(0).reverse()) fn(); });
function sql(path: string, statement: string) {
  const db = new DatabaseSync(path);
  try { db.exec(statement); } finally { db.close(); }
}
function fixture() {
  const dir = mkdtempSync(join(tmpdir(),"tmo-anchored-"));
  cleanup.push(() => rmSync(dir,{recursive:true,force:true}));
  const registryPath = join(dir,"registry.sqlite");
  const anchorPath = join(dir,"anchor.sqlite");
  const registry = new SqliteAuditKeyRegistry(registryPath);
  cleanup.push(() => registry.close());
  const anchor = new SqliteAuditRegistryAnchor(anchorPath,authority.publicKey);
  cleanup.push(() => anchor.close());
  const initial = new AuditKeyRegistry();
  const entry = initial.register({publicKey:target.publicKey,purpose:"LINEAGE",validFrom:0,validUntil:null});
  const snapshot = captureAuditKeyRegistryState(initial);
  expect(registry.initialize(id,snapshot,snapshot.digest).status).toBe("COMMITTED");
  const genesis = createRegistryCheckpoint(authority.privateKey,id,0,snapshot.digest,null,1000);
  const trust = {registryId:id,expectedHead:digest(genesis),expectedRevision:0,expectedStateDigest:snapshot.digest,trustedAt:1000};
  function anchorGenesis() {
    expect(anchor.advance(id,genesis,null,snapshot.digest,1000).status).toBe("COMMITTED");
  }
  function advance() {
    const revocation = createAuditKeyRevocation(admin.privateKey,id,0,snapshot.digest,entry.keyId,2000,"KEY_COMPROMISE");
    const result = registry.revoke(revocation,{registryId:id,expectedRevision:0,expectedDigest:snapshot.digest,authorityPublicKey:admin.publicKey,trustedAt:2000});
    if(result.status !== "COMMITTED") throw new Error(result.reason);
    const next = createRegistryCheckpoint(authority.privateKey,id,1,result.digest,digest(genesis),2000);
    const nextTrust = {...trust,expectedHead:digest(next),expectedRevision:1,expectedStateDigest:result.digest,trustedAt:2000};
    return {next,nextTrust};
  }
  return {registry,anchor,registryPath,anchorPath,snapshot,trust,genesis,anchorGenesis,advance};
}
describe("Anchored registry reconstruction",()=>{
  it("verifies matching genesis",()=>{
    const f=fixture(); f.anchorGenesis();
    const result=restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust);
    if(result.status!=="VERIFIED") throw new Error(result.reason);
    expect(result.snapshot).toEqual(f.snapshot);
    expect(result.checkpoint.head).toBe(f.trust.expectedHead);
  });
  it("returns immutable snapshots",()=>{
    const f=fixture(); f.anchorGenesis();
    const result=restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust);
    if(result.status!=="VERIFIED") throw new Error(result.reason);
    for(const value of [result,result.checkpoint,result.snapshot,result.snapshot.state,result.snapshot.state.entries,result.snapshot.state.entries[0]]) expect(Object.isFrozen(value)).toBe(true);
  });
  it("rejects missing anchor",()=>{
    const f=fixture();
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
  it("rejects mismatched independent references",()=>{
    const f=fixture(); f.anchorGenesis();
    for(const trust of [{...f.trust,expectedHead:digest("wrong")},{...f.trust,expectedRevision:1},{...f.trust,expectedStateDigest:digest("wrong")},{...f.trust,registryId:"other"},{...f.trust,trustedAt:999}]) expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,trust).status).toBe("UNVERIFIED");
  });
  it("rejects malformed trust",()=>{
    const f=fixture(); f.anchorGenesis();
    for(const trust of [{...f.trust,expectedHead:"bad"},{...f.trust,expectedRevision:-1},{...f.trust,trustedAt:NaN}]) expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,trust).status).toBe("UNVERIFIED");
  });
  it("rejects registry ahead of anchor",()=>{
    const f=fixture(); f.anchorGenesis(); f.advance();
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
  it("verifies synchronized successor",()=>{
    const f=fixture(); f.anchorGenesis(); const {next,nextTrust}=f.advance();
    expect(f.anchor.advance(id,next,f.trust.expectedHead,nextTrust.expectedStateDigest,2000).status).toBe("COMMITTED");
    const result=restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,nextTrust);
    if(result.status!=="VERIFIED") throw new Error(result.reason);
    expect(result.snapshot.state.entries[0]?.status).toBe("REVOKED");
  });
  it("rejects old trust after synchronized advancement",()=>{
    const f=fixture(); f.anchorGenesis(); const {next,nextTrust}=f.advance();
    expect(f.anchor.advance(id,next,f.trust.expectedHead,nextTrust.expectedStateDigest,2000).status).toBe("COMMITTED");
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
  it("rejects registry rollback",()=>{
    const f=fixture(); f.anchorGenesis(); const {next,nextTrust}=f.advance();
    expect(f.anchor.advance(id,next,f.trust.expectedHead,nextTrust.expectedStateDigest,2000).status).toBe("COMMITTED");
    const db=new DatabaseSync(f.registryPath);
    try { db.prepare("UPDATE audit_key_registries SET revision=0,state_digest=?,snapshot=? WHERE registry_id=?").run(f.snapshot.digest,canonicalize(f.snapshot),id); } finally {db.close();}
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,nextTrust).status).toBe("UNVERIFIED");
  });
  it("rejects anchor rollback",()=>{
    const f=fixture(); f.anchorGenesis(); const {next,nextTrust}=f.advance();
    expect(f.anchor.advance(id,next,f.trust.expectedHead,nextTrust.expectedStateDigest,2000).status).toBe("COMMITTED");
    sql(f.anchorPath,"DELETE FROM registry_anchor WHERE revision=1");
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,nextTrust).status).toBe("UNVERIFIED");
  });
  it("rejects corrupt registry storage",()=>{
    const f=fixture(); f.anchorGenesis();
    sql(f.registryPath,"UPDATE audit_key_registries SET snapshot='{}'");
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
  it("rejects corrupt anchor storage",()=>{
    const f=fixture(); f.anchorGenesis();
    sql(f.anchorPath,"UPDATE registry_anchor SET record='{}'");
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
  it("rejects missing registry",()=>{
    const f=fixture(); f.anchorGenesis();
    sql(f.registryPath,"DELETE FROM audit_key_registries");
    expect(restoreAnchoredAuditKeyRegistry(f.registry,f.anchor,f.trust).status).toBe("UNVERIFIED");
  });
});
