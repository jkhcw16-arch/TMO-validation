import { DatabaseSync } from "node:sqlite";
import type { KeyObject } from "node:crypto";
import { canonicalize, digest } from "./canonical.js";
import { createImmutableSnapshot } from "./immutable-snapshot.js";
import { checkAuditChainId, checkAuditRecordLimits, checkAuditHistoryLimits, DEFAULT_AUDIT_RUNTIME_LIMITS } from "./audit-runtime-limits.js";
import { verifyAuditSecurityEventChain, type SecurityEventChainTrust } from "./audit-security-event-chain.js";
import type { SignedAuditSecurityEvent } from "./audit-security-event.js";

export interface SecurityHistoryHead {
  readonly head: string;
  readonly sequence: number;
  readonly revision: number;
  readonly stateDigest: string;
}
export type SecurityHistoryWriteResult =
  | { readonly status: "COMMITTED"; readonly checkpoint: SecurityHistoryHead }
  | { readonly status: "REJECTED" | "UNCONFIRMED"; readonly reason: string };

export class SqliteAuditSecurityHistory {
  readonly #db: DatabaseSync;
  readonly #authority: KeyObject;
  constructor(path: string, authority: KeyObject) {
    if (authority.type !== "public" || authority.asymmetricKeyType !== "ed25519") throw new TypeError("Ed25519 public key required");
    this.#authority = authority;
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS security_events (registry_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence>=0), record TEXT NOT NULL, PRIMARY KEY(registry_id,sequence))");
    } catch (error) { this.#db.close(); throw error; }
  }
  private records(id: string): readonly SignedAuditSecurityEvent[] {
    const limits=DEFAULT_AUDIT_RUNTIME_LIMITS;
    const records: SignedAuditSecurityEvent[]=[];
    let bytes=2;
    const rows=this.#db.prepare("SELECT sequence, CASE WHEN typeof(record)='text' AND length(CAST(record AS BLOB))<=? THEN record ELSE NULL END AS record FROM security_events WHERE registry_id=? ORDER BY sequence LIMIT ?").iterate(limits.maxRecordBytes,id,limits.maxHistoryRecords+1);
    for (const row of rows) {
      if (records.length>=limits.maxHistoryRecords || row.sequence!==records.length || typeof row.record!=="string") throw new Error("Invalid stored event");
      bytes+=Buffer.byteLength(row.record)+(records.length?1:0);
      if(bytes>limits.maxHistoryBytes) throw new Error("History budget exceeded");
      const value: unknown=JSON.parse(row.record);
      if(checkAuditRecordLimits(value).status!=="WITHIN_LIMITS" || canonicalize(value)!==row.record) throw new Error("Invalid event encoding");
      records.push(value as SignedAuditSecurityEvent);
    }
    return records;
  }
  private verify(records: readonly SignedAuditSecurityEvent[], id: string, expected: SecurityHistoryHead, trustedAt: number): boolean {
    const trust: SecurityEventChainTrust={registryId:id,authorityPublicKey:this.#authority,expectedHead:expected.head,expectedSequence:expected.sequence,expectedRevision:expected.revision,expectedStateDigest:expected.stateDigest,trustedAt};
    return verifyAuditSecurityEventChain(records,trust).status==="VERIFIED";
  }
  restore(id: string, expected: SecurityHistoryHead, trustedAt: number): readonly SignedAuditSecurityEvent[] | null {
    try {
      if(checkAuditChainId(id).status!=="WITHIN_LIMITS") return null;
      const records=this.records(id);
      if(!this.verify(records,id,expected,trustedAt)) return null;
      return createImmutableSnapshot(records).value as unknown as readonly SignedAuditSecurityEvent[];
    } catch { return null; }
  }
  append(id: string, input: unknown, expected: SecurityHistoryHead | null, trustedAt: number): SecurityHistoryWriteResult {
    const reject=(reason:string): SecurityHistoryWriteResult=>Object.freeze({status:"REJECTED" as const,reason});
    let event: SignedAuditSecurityEvent;
    let prior: SecurityHistoryHead | null;
    try {
      if(checkAuditChainId(id).status!=="WITHIN_LIMITS" || !Number.isSafeInteger(trustedAt) || trustedAt<0 || checkAuditRecordLimits(input).status!=="WITHIN_LIMITS") return reject("Invalid append input");
      event=createImmutableSnapshot(input).value as unknown as SignedAuditSecurityEvent;
      prior=expected===null?null:createImmutableSnapshot(expected).value as unknown as SecurityHistoryHead;
      if(!event || !event.statement) return reject("Missing event statement");
    } catch { return reject("Invalid append input"); }
    let transaction=false;
    try {
      this.#db.exec("BEGIN IMMEDIATE"); transaction=true;
      const records=this.records(id);
      if(prior===null ? records.length!==0 : !this.verify(records,id,prior,trustedAt)) {
        this.#db.exec("ROLLBACK"); transaction=false; return reject("Trusted predecessor mismatch");
      }
      const next=[...records,event];
      const checkpoint: SecurityHistoryHead=Object.freeze({head:digest(event),sequence:records.length,revision:event.statement.revision,stateDigest:event.statement.stateDigest});
      if(checkAuditHistoryLimits(next).status!=="WITHIN_LIMITS" || !this.verify(next,id,checkpoint,trustedAt)) {
        this.#db.exec("ROLLBACK"); transaction=false; return reject("Invalid event transition");
      }
      const inserted=this.#db.prepare("INSERT INTO security_events(registry_id,sequence,record) VALUES(?,?,?)").run(id,checkpoint.sequence,canonicalize(event));
      if(Number(inserted.changes)!==1 || !this.verify(this.records(id),id,checkpoint,trustedAt)) throw new Error("Precommit verification failed");
      this.#db.exec("COMMIT"); transaction=false;
      return Object.freeze({status:"COMMITTED" as const,checkpoint});
    } catch {
      if(transaction) { try { this.#db.exec("ROLLBACK"); } catch { /* reconcile externally */ } }
      return Object.freeze({status:"UNCONFIRMED" as const,reason:"Storage failure; reconcile against trusted head before retry"});
    }
  }
  close(): void { this.#db.close(); }
}
