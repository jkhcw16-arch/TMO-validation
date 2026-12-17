import { DatabaseSync } from "node:sqlite";
import type { KeyObject } from "node:crypto";
import { canonicalize, digest } from "./canonical.js";
import { createImmutableSnapshot } from "./immutable-snapshot.js";
import { checkAuditRecordLimits, checkAuditChainId, DEFAULT_AUDIT_RUNTIME_LIMITS } from "./audit-runtime-limits.js";
import { verifyRegistryCheckpoint, type SignedRegistryCheckpoint } from "./audit-registry-checkpoint.js";
import { verifyRegistryCheckpointChain } from "./audit-registry-checkpoint-chain.js";

export interface RegistryAnchorHead {
  readonly revision: number;
  readonly head: string;
  readonly stateDigest: string;
  readonly timestamp: number;
}
export type RegistryAnchorWriteResult =
  | { readonly status: "COMMITTED"; readonly checkpoint: RegistryAnchorHead }
  | { readonly status: "REJECTED" | "UNCONFIRMED"; readonly reason: string };
function reject(reason: string): RegistryAnchorWriteResult {
  return Object.freeze({ status: "REJECTED" as const, reason });
}
function hex(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
export class SqliteAuditRegistryAnchor {
  readonly #db: DatabaseSync;
  readonly #authority: KeyObject;
  constructor(path: string, authority: KeyObject) {
    if (authority.type !== "public" || authority.asymmetricKeyType !== "ed25519") throw new TypeError("Ed25519 authority required");
    this.#authority = authority;
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS registry_anchor (registry_id TEXT NOT NULL, revision INTEGER NOT NULL, record TEXT NOT NULL, PRIMARY KEY(registry_id,revision));");
    } catch (error) { this.#db.close(); throw error; }
  }
  private records(id: string): readonly SignedRegistryCheckpoint[] {
    const limits = DEFAULT_AUDIT_RUNTIME_LIMITS;
    const records: SignedRegistryCheckpoint[] = [];
    let bytes = 2;
    for (const row of this.#db.prepare("SELECT revision, CASE WHEN length(CAST(record AS BLOB)) <= ? THEN record ELSE NULL END AS record FROM registry_anchor WHERE registry_id=? ORDER BY revision LIMIT ?").iterate(limits.maxRecordBytes,id,limits.maxHistoryRecords+1)) {
      if (row.revision !== records.length || typeof row.record !== "string" || records.length >= limits.maxHistoryRecords) throw new Error("Invalid anchor history");
      bytes += Buffer.byteLength(row.record) + (records.length ? 1 : 0);
      if (bytes > limits.maxHistoryBytes) throw new Error("Anchor history limit");
      const record = JSON.parse(row.record);
      if (checkAuditRecordLimits(record).status !== "WITHIN_LIMITS" || canonicalize(record) !== row.record) throw new Error("Invalid anchor record");
      records.push(record);
    }
    return records;
  }
  private verified(id: string, records: readonly SignedRegistryCheckpoint[], trustedAt: number): RegistryAnchorHead | null {
    const last = records[records.length-1];
    if (!last) return null;
    const result = verifyRegistryCheckpointChain(records,{registryId:id,authorityPublicKey:this.#authority,expectedHead:digest(last),expectedRevision:records.length-1,expectedStateDigest:last.statement.stateDigest,trustedAt});
    if (result.status !== "VERIFIED") throw new Error(result.reason);
    return Object.freeze({revision:result.revision,head:result.head,stateDigest:result.stateDigest,timestamp:result.timestamp});
  }
  read(id: string, trustedAt: number): RegistryAnchorHead | null {
    try {
      if (checkAuditChainId(id).status !== "WITHIN_LIMITS") return null;
      return this.verified(id,this.records(id),trustedAt);
    } catch { return null; }
  }
  advance(id: string, input: unknown, expectedHead: string | null, expectedStateDigest: string, trustedAt: number): RegistryAnchorWriteResult {
    try {
      if (checkAuditChainId(id).status !== "WITHIN_LIMITS" || !hex(expectedStateDigest) ||
          (expectedHead !== null && !hex(expectedHead)) || !Number.isSafeInteger(trustedAt) || trustedAt < 0 ||
          checkAuditRecordLimits(input).status !== "WITHIN_LIMITS") return reject("Invalid anchor request");
      const record = createImmutableSnapshot(input).value as unknown as SignedRegistryCheckpoint;
      this.#db.exec("BEGIN IMMEDIATE");
      try {
        const records = this.records(id);
        const prior = this.verified(id,records,trustedAt);
        if ((prior?.head ?? null) !== expectedHead) { this.#db.exec("ROLLBACK"); return reject("Anchor compare-and-set mismatch"); }
        const revision = records.length;
        const verified = verifyRegistryCheckpoint(record,{registryId:id,revision,stateDigest:expectedStateDigest,previousCheckpointDigest:expectedHead,trustedAt,authorityPublicKey:this.#authority});
        if (verified.status !== "VERIFIED" || (prior && (prior.timestamp > trustedAt || prior.stateDigest === expectedStateDigest))) {
          this.#db.exec("ROLLBACK"); return reject("Invalid checkpoint transition");
        }
        const next = this.verified(id,[...records,record],trustedAt);
        if (!next) throw new Error("Missing next checkpoint");
        const inserted = this.#db.prepare("INSERT INTO registry_anchor(registry_id,revision,record) VALUES(?,?,?)").run(id,revision,canonicalize(record));
        if (inserted.changes !== 1) throw new Error("Anchor insert failed");
        const persisted = this.verified(id,this.records(id),trustedAt);
        if (!persisted || persisted.head !== next.head || persisted.revision !== revision) throw new Error("Anchor persistence mismatch");
        this.#db.exec("COMMIT");
        return Object.freeze({status:"COMMITTED" as const,checkpoint:persisted});
      } catch (error) { try { this.#db.exec("ROLLBACK"); } catch {} throw error; }
    } catch { return Object.freeze({status:"UNCONFIRMED" as const,reason:"Anchor persistence failed; reconcile before retry"}); }
  }
  close(): void { this.#db.close(); }
}
