import {DatabaseSync} from "node:sqlite";
import type {KeyObject} from "node:crypto";
import {canonicalize,digest} from "./canonical.js";
import {replayDerivedOptimization} from "./epistemic-optimization-replay.js";
import type {SignedAudit} from "./signed-audit.js";
type Args=Parameters<typeof replayDerivedOptimization>;
type Snapshot=Args[7][number];
type Trust={chainId:string;scope:string;at:number;logKey:KeyObject;keys:Args[6]};
export class SqliteOptimizationHistory {
 private readonly db:DatabaseSync;
 constructor(path:string){
 this.db=new DatabaseSync(path);
 try{this.db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS optimization_history(chain_id TEXT NOT NULL, sequence INTEGER NOT NULL, record TEXT NOT NULL, snapshot TEXT NOT NULL, PRIMARY KEY(chain_id,sequence));");}catch(e){this.db.close();throw e;}
 }
 close(){this.db.close();}
 private read(chainId:string){
 const records:SignedAudit[]=[],snapshots:Snapshot[]=[];
 let bytes=0;
 for(const row of this.db.prepare("SELECT sequence,length(CAST(record AS BLOB))+length(CAST(snapshot AS BLOB)) AS bytes,CASE WHEN length(CAST(record AS BLOB))+length(CAST(snapshot AS BLOB))<=8388608 THEN record END AS record,CASE WHEN length(CAST(record AS BLOB))+length(CAST(snapshot AS BLOB))<=8388608 THEN snapshot END AS snapshot FROM optimization_history WHERE chain_id=? ORDER BY sequence LIMIT 1001").iterate(chainId)){
 bytes+=Number(row.bytes);
 if(records.length>=1000||bytes>67108864||Number(row.sequence)!==records.length||typeof row.record!=="string"||typeof row.snapshot!=="string")throw new Error("Storage bounds or sequence");
 const r=JSON.parse(row.record) as SignedAudit,s=JSON.parse(row.snapshot) as Snapshot;
 if(canonicalize(r)!==row.record||canonicalize(s)!==row.snapshot)throw new Error("Noncanonical storage");
 records.push(r);snapshots.push(s);
 }
 return {records,snapshots};
 }
 private verify(h:ReturnType<SqliteOptimizationHistory["read"]>,t:Trust,head:string){
 return replayDerivedOptimization(h.records,t.chainId,head,t.scope,t.at,t.logKey,t.keys,h.snapshots);
 }
 restore(t:Trust,expectedHead:string){
 try{this.db.exec("BEGIN DEFERRED");try{const z=this.verify(this.read(t.chainId),t,expectedHead);this.db.exec("COMMIT");return z;}catch(e){this.db.exec("ROLLBACK");throw e;}}catch{return {status:"INDETERMINATE" as const};}
 }
 append(t:Trust,expectedHead:string|null,record:SignedAudit,snapshot:Snapshot){
 let attempted=false;
 try{
 const rs=canonicalize(record),ss=canonicalize(snapshot);
 if(Buffer.byteLength(rs)+Buffer.byteLength(ss)>8388608)return {status:"REJECTED" as const};
 const r=JSON.parse(rs) as SignedAudit,s=JSON.parse(ss) as Snapshot;
 this.db.exec("BEGIN IMMEDIATE");
 try{
 const h=this.read(t.chainId);
 const last=h.records.at(-1);
 if((last?digest(last):null)!==expectedHead||h.records.length>=1000)throw new Error("Stale head");
 const head=digest(r),next={records:[...h.records,r],snapshots:[...h.snapshots,s]};
 if(this.verify(next,t,head).status!=="VERIFIED")throw new Error("Invalid replay");
 attempted=true;
 this.db.prepare("INSERT INTO optimization_history(chain_id,sequence,record,snapshot) VALUES(?,?,?,?)").run(t.chainId,h.records.length,rs,ss);
 // The write lock excludes competing writers. Compare the complete bounded,
 // canonical readback with the exact history already independently verified.
 // No cross-transaction cache or trusted database flag is used.
 const stored=this.read(t.chainId);
 if(stored.records.length!==next.records.length||stored.snapshots.length!==next.snapshots.length||
 stored.records.some((v,i)=>canonicalize(v)!==canonicalize(next.records[i]))||
 stored.snapshots.some((v,i)=>canonicalize(v)!==canonicalize(next.snapshots[i])))throw new Error("Readback failed");
 this.db.exec("COMMIT");
 return {status:"PERSISTED" as const,head};
 }catch(e){this.db.exec("ROLLBACK");throw e;}
 }catch{return {status:attempted?"UNCONFIRMED" as const:"REJECTED" as const};}
 }
}
