import { afterEach, describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { AuditKeyRegistry } from "../../src/validation/audit-key-registry";
import { captureAuditKeyRegistryState } from "../../src/validation/audit-key-registry-state";
import { SqliteAuditKeyRegistry } from "../../src/validation/sqlite-audit-key-registry";
import { SqliteAuditRegistryAnchor } from "../../src/validation/sqlite-audit-registry-anchor";
import { createRegistryCheckpoint } from "../../src/validation/audit-registry-checkpoint";
import { createAuditKeyRotation } from "../../src/validation/audit-key-rotation";
import { createAuditKeyRevocation } from "../../src/validation/audit-key-revocation";
import { createHistoricalAuditSignature, verifyHistoricalAuditSignature } from "../../src/validation/historical-audit-signature";
import { digest, canonicalize } from "../../src/validation/canonical";
import { signAudit } from "../../src/validation/signed-audit";

const signer=generateKeyPairSync("ed25519");
const successor=generateKeyPairSync("ed25519");
const authority=generateKeyPairSync("ed25519");
const admin=generateKeyPairSync("ed25519");
const id="synthetic-registry";
const cleanup:(()=>void)[]=[];
afterEach(()=>{for(const fn of cleanup.splice(0).reverse())fn();});
function fixture(){
  const dir=mkdtempSync(join(tmpdir(),"tmo-historical-"));
  cleanup.push(()=>rmSync(dir,{recursive:true,force:true}));
  const path=join(dir,"registry.sqlite");
  const registry=new SqliteAuditKeyRegistry(path);
  cleanup.push(()=>registry.close());
  const anchor=new SqliteAuditRegistryAnchor(join(dir,"anchor.sqlite"),authority.publicKey);
  cleanup.push(()=>anchor.close());
  const initial=new AuditKeyRegistry();
  const entry=initial.register({publicKey:signer.publicKey,purpose:"LINEAGE",validFrom:1000,validUntil:9000});
  const snapshot=captureAuditKeyRegistryState(initial);
  expect(registry.initialize(id,snapshot,snapshot.digest).status).toBe("COMMITTED");
  const genesis=createRegistryCheckpoint(authority.privateKey,id,0,snapshot.digest,null,3000);
  expect(anchor.advance(id,genesis,null,snapshot.digest,3000).status).toBe("COMMITTED");
  const trust={registryId:id,expectedHead:digest(genesis),expectedRevision:0,expectedStateDigest:snapshot.digest,trustedAt:3000,purpose:"LINEAGE" as const,trustedSigningTime:2000};
  const record=createHistoricalAuditSignature(signer.privateKey,id,"LINEAGE",2000,{synthetic:true});
  function advance(kind:"rotate"|"revoke"){
    const result=kind==="rotate"
      ?registry.rotate(id,createAuditKeyRotation(signer.privateKey,successor.privateKey,"LINEAGE",4000,null),4000,0,snapshot.digest)
      :registry.revoke(createAuditKeyRevocation(admin.privateKey,id,0,snapshot.digest,entry.keyId,4000,"KEY_COMPROMISE"),{registryId:id,expectedRevision:0,expectedDigest:snapshot.digest,authorityPublicKey:admin.publicKey,trustedAt:4000});
    if(result.status!=="COMMITTED")throw new Error(result.reason);
    const next=createRegistryCheckpoint(authority.privateKey,id,1,result.digest,digest(genesis),5000);
    expect(anchor.advance(id,next,digest(genesis),result.digest,5000).status).toBe("COMMITTED");
    return {...trust,expectedHead:digest(next),expectedRevision:1,expectedStateDigest:result.digest,trustedAt:5000};
  }
  return {registry,anchor,trust,record,advance,path,snapshot};
}
describe("Anchored historical signatures",()=>{
  it("verifies authenticated historical data",()=>{
    const f=fixture();const result=verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,f.trust);
    if(result.status!=="VERIFIED")throw new Error(result.reason);
    expect(result.statement.data).toEqual({synthetic:true});
    expect(result.registryHead).toBe(f.trust.expectedHead);
    expect(Object.isFrozen(result.statement)).toBe(true);
  });
  it("supports JSON transport",()=>{
    const f=fixture();expect(verifyHistoricalAuditSignature(JSON.parse(JSON.stringify(f.record)),f.registry,f.anchor,f.trust).status).toBe("VERIFIED");
  });
  it("preserves retired-key historical verification",()=>{
    const f=fixture();const trust=f.advance("rotate");
    expect(verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,trust).status).toBe("VERIFIED");
  });
  it("rejects retired key at retirement boundary",()=>{
    const f=fixture();const trust=f.advance("rotate");
    const record=createHistoricalAuditSignature(signer.privateKey,id,"LINEAGE",4000,{synthetic:true});
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...trust,trustedSigningTime:4000}).status).toBe("REJECTED");
  });
  it("accepts authorized successor",()=>{
    const f=fixture();const trust=f.advance("rotate");
    const record=createHistoricalAuditSignature(successor.privateKey,id,"LINEAGE",4000,{synthetic:true});
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...trust,trustedSigningTime:4000}).status).toBe("VERIFIED");
  });
  it("rejects successor before activation",()=>{
    const f=fixture();const trust=f.advance("rotate");
    const record=createHistoricalAuditSignature(successor.privateKey,id,"LINEAGE",3999,{synthetic:true});
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...trust,trustedSigningTime:3999}).status).toBe("REJECTED");
  });
  it("rejects historical signature after conservative revocation",()=>{
    const f=fixture();expect(verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,f.advance("revoke")).status).toBe("REJECTED");
  });
  it("rejects signing before authorization",()=>{
    const f=fixture();const record=createHistoricalAuditSignature(signer.privateKey,id,"LINEAGE",999,null);
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...f.trust,trustedSigningTime:999}).status).toBe("REJECTED");
  });
  it("rejects signing after checkpoint time",()=>{
    const f=fixture();const record=createHistoricalAuditSignature(signer.privateKey,id,"LINEAGE",3001,null);
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...f.trust,trustedSigningTime:3001,trustedAt:4000}).status).toBe("REJECTED");
  });
  it("rejects purpose substitution even with valid signature",()=>{
    const f=fixture();const record=createHistoricalAuditSignature(signer.privateKey,id,"SNAPSHOT",2000,null);
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,{...f.trust,purpose:"SNAPSHOT"}).status).toBe("REJECTED");
  });
  it("rejects mismatched independent signing time",()=>{
    const f=fixture();expect(verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,{...f.trust,trustedSigningTime:2001}).status).toBe("REJECTED");
  });
  it("rejects unknown signing key",()=>{
    const f=fixture();const record=createHistoricalAuditSignature(successor.privateKey,id,"LINEAGE",2000,null);
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
  it("rejects tampered data",()=>{
    const f=fixture();const record={...f.record,statement:{...f.record.statement,data:false}};
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
  it("rejects substituted proof",()=>{
    const f=fixture();const record={...f.record,proof:signAudit(f.record.statement,successor.privateKey)};
    expect(verifyHistoricalAuditSignature(record,f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
  it("rejects stale independent head",()=>{
    const f=fixture();f.advance("rotate");
    expect(verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
  it("rejects registry rollback after revocation",()=>{
    const f=fixture();const trust=f.advance("revoke");
    const db=new DatabaseSync(f.path);
    try{db.prepare("UPDATE audit_key_registries SET revision=0,state_digest=?,snapshot=? WHERE registry_id=?").run(f.snapshot.digest,canonicalize(f.snapshot),id);}finally{db.close();}
    expect(verifyHistoricalAuditSignature(f.record,f.registry,f.anchor,trust).status).toBe("REJECTED");
  });
  it("rejects malformed envelopes",()=>{
    const f=fixture();for(const input of [null,{},[],42])expect(verifyHistoricalAuditSignature(input,f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
  it("rejects oversized input",()=>{
    const f=fixture();expect(verifyHistoricalAuditSignature({...f.record,proof:{...f.record.proof,payload:"A".repeat(1100000)}},f.registry,f.anchor,f.trust).status).toBe("REJECTED");
  });
});
