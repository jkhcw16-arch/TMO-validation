import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SqliteAuditSecurityHistory } from "../../src/validation/sqlite-audit-security-history";
import { createAuditSecurityEvent, type AuditSecurityEventInput } from "../../src/validation/audit-security-event";
import { digest } from "../../src/validation/canonical";

const key=generateKeyPairSync("ed25519");
const other=generateKeyPairSync("ed25519");
const id="synthetic-registry";
const genesis: AuditSecurityEventInput={registryId:id,sequence:0,eventType:"REGISTRY_INITIALIZED",timestamp:1000,previousEventDigest:null,previousRevision:null,revision:0,previousStateDigest:null,stateDigest:digest("initial"),data:null};
const a=createAuditSecurityEvent(genesis,key.privateKey);
const head={head:digest(a),sequence:0,revision:0,stateDigest:genesis.stateDigest};
const rotation: AuditSecurityEventInput={...genesis,sequence:1,eventType:"KEY_ROTATED",timestamp:2000,previousEventDigest:head.head,previousRevision:0,revision:1,previousStateDigest:head.stateDigest,stateDigest:digest("next")};
const b=createAuditSecurityEvent(rotation,key.privateKey);
const next={head:digest(b),sequence:1,revision:1,stateDigest:rotation.stateDigest};
describe("Durable authenticated security history",()=>{
 let dir:string,path:string,store:SqliteAuditSecurityHistory;
 beforeEach(()=>{dir=mkdtempSync(join(tmpdir(),"security-history-"));path=join(dir,"history.db");store=new SqliteAuditSecurityHistory(path,key.publicKey);});
 afterEach(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
 function initialize(){expect(store.append(id,a,null,1000).status).toBe("COMMITTED");}
 function sql(statement:string){const db=new DatabaseSync(path);try{db.exec(statement);}finally{db.close();}}
 it("commits genesis",()=>{expect(store.append(id,a,null,1000)).toEqual({status:"COMMITTED",checkpoint:head});});
 it("appends authenticated successor",()=>{initialize();expect(store.append(id,b,head,2000)).toEqual({status:"COMMITTED",checkpoint:next});});
 it("restores immutable history",()=>{initialize();store.append(id,b,head,2000);const records=store.restore(id,next,2000);expect(records).toEqual([a,b]);expect(Object.isFrozen(records)).toBe(true);expect(Object.isFrozen(records?.[0])).toBe(true);});
 it("persists across reopen",()=>{initialize();store.append(id,b,head,2000);store.close();store=new SqliteAuditSecurityHistory(path,key.publicKey);expect(store.restore(id,next,2000)).toEqual([a,b]);});
 it("rejects repeated genesis",()=>{initialize();expect(store.append(id,a,null,2000).status).toBe("REJECTED");});
 it("rejects missing genesis",()=>{expect(store.append(id,b,null,2000).status).toBe("REJECTED");});
 it("rejects stale predecessor",()=>{initialize();store.append(id,b,head,2000);expect(store.append(id,b,head,2000).status).toBe("REJECTED");});
 it("rejects competing append from second connection",()=>{initialize();const second=new SqliteAuditSecurityHistory(path,key.publicKey);try{expect(store.append(id,b,head,2000).status).toBe("COMMITTED");const fork=createAuditSecurityEvent({...rotation,data:"fork"},key.privateKey);expect(second.append(id,fork,head,2000).status).toBe("REJECTED");}finally{second.close();}});
 it("rejects unauthorized signer",()=>{initialize();expect(store.append(id,createAuditSecurityEvent(rotation,other.privateKey),head,2000).status).toBe("REJECTED");expect(store.restore(id,head,2000)).toEqual([a]);});
 it("rejects future event",()=>{initialize();expect(store.append(id,b,head,1999).status).toBe("REJECTED");});
 it("rejects wrong registry",()=>{expect(store.append("other",a,null,1000).status).toBe("REJECTED");});
 it("rejects stale restore head",()=>{initialize();store.append(id,b,head,2000);expect(store.restore(id,head,2000)).toBeNull();});
 it("detects deleted tail against trusted head",()=>{initialize();store.append(id,b,head,2000);sql("DELETE FROM security_events WHERE sequence=1");expect(store.restore(id,next,2000)).toBeNull();});
 it("detects corrupted record",()=>{initialize();sql("UPDATE security_events SET record='{}'");expect(store.restore(id,head,2000)).toBeNull();});
 it("rolls back aborted insert",()=>{initialize();sql("CREATE TRIGGER fail_insert BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'test'); END");expect(store.append(id,b,head,2000).status).toBe("UNCONFIRMED");expect(store.restore(id,head,2000)).toEqual([a]);});
 it("detects ignored insert",()=>{initialize();sql("CREATE TRIGGER ignore_insert BEFORE INSERT ON security_events BEGIN SELECT RAISE(IGNORE); END");expect(store.append(id,b,head,2000).status).toBe("UNCONFIRMED");expect(store.restore(id,head,2000)).toEqual([a]);});
 it("rolls back postinsert corruption",()=>{initialize();sql("CREATE TRIGGER corrupt_insert AFTER INSERT ON security_events BEGIN UPDATE security_events SET record='{}' WHERE sequence=NEW.sequence; END");expect(store.append(id,b,head,2000).status).toBe("UNCONFIRMED");expect(store.restore(id,head,2000)).toEqual([a]);});
 it("rejects oversized input",()=>{expect(store.append(id,{data:"x".repeat(1100000)},null,1000).status).toBe("REJECTED");});
});
