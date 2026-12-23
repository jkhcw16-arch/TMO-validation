
import { DatabaseSync } from "node:sqlite";
import { createHash, type KeyObject } from "node:crypto";
import { reconstructAuditEntry } from "./audit-authenticated-entry.js";
import type { AuditAppendTrust } from "./audit-runtime-writer.js";

import {
  canonicalize,
  digest
} from "./canonical.js";

import {
  verifyLineage
} from "./audit-lineage.js";

import {
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  validAuditRuntimeLimits,
  checkAuditRecordLimits,
  checkAuditHistoryLimits,
  checkAuditChainId,
  type AuditRuntimeLimits
} from "./audit-runtime-limits.js";

import type {
  SignedAudit
} from "./signed-audit.js";

import type {
  TrustedGenesis
} from "./audit-genesis.js";

import type {
  AuditCheckpoint
} from "./audit-checkpoint.js";

type TransactionAppendResult =
  | { readonly status: "PERSISTED"; readonly sequence: number;
      readonly head: string; readonly snapshotDigest: string }
  | { readonly status: "REJECTED" | "UNCONFIRMED"; readonly reason: string };

export class SqliteAuditHistory {
  private readonly db: DatabaseSync;

  private readonly limits:
    Readonly<AuditRuntimeLimits>;

  constructor(
    path: string,
    limits: AuditRuntimeLimits =
      DEFAULT_AUDIT_RUNTIME_LIMITS
  ) {
    if (!validAuditRuntimeLimits(limits)) {
      throw new TypeError(
        "Invalid audit storage resource limits"
      );
    }

    this.limits = Object.freeze({
      ...limits
    });

    this.db = new DatabaseSync(path);

    try {
      this.db.exec(`
        PRAGMA busy_timeout = 5000;
        PRAGMA synchronous = FULL;

        CREATE TABLE IF NOT EXISTS audit_history (
          chain_id TEXT NOT NULL,
          sequence INTEGER NOT NULL CHECK(sequence >= 0),
          record TEXT NOT NULL,
          record_digest TEXT NOT NULL,
          PRIMARY KEY(chain_id, sequence)
        );

        CREATE TABLE IF NOT EXISTS history_checkpoints (
          chain_id TEXT PRIMARY KEY,
          length INTEGER NOT NULL CHECK(length > 0),
          head TEXT NOT NULL
        );
      `);
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  private validChain(
    chainId: string
  ): boolean {
    return (
      checkAuditChainId(
        chainId,
        this.limits
      ).status === "WITHIN_LIMITS"
    );
  }

  private validHead(
    head: unknown
  ): head is string {
    return (
      typeof head === "string" &&
      /^[a-f0-9]{64}$/.test(head)
    );
  }

  private validLength(
    length: number
  ): boolean {
    return (
      Number.isSafeInteger(length) &&
      length > 0 &&
      length <= this.limits.maxHistoryRecords
    );
  }

  private assertRecordBudget(
    record: unknown
  ): number {
    const result = checkAuditRecordLimits(
      record,
      this.limits
    );

    if (result.status !== "WITHIN_LIMITS") {
      throw new Error(
        `Record resource limit: ${result.code}`
      );
    }
    return result.bytes;
  }

  private assertHistoryBudget(
    records: readonly unknown[]
  ): void {
    const result = checkAuditHistoryLimits(
      records,
      this.limits
    );

    if (result.status !== "WITHIN_LIMITS") {
      throw new Error(
        `History resource limit: ${result.code}`
      );
    }
  }

  private assertPayloadBudget(
    record: SignedAudit
  ): number {
    if (
      record === null ||
      typeof record !== "object" ||
      typeof record.payload !== "string"
    ) {
      throw new Error(
        "Invalid signed record payload"
      );
    }

    const bytes = this.assertRecordBudget(record);

    const payload = JSON.parse(
      record.payload
    );

    this.assertRecordBudget(payload);
    return bytes;
  }

  private copyRecord(
    input: SignedAudit
  ): SignedAudit {
    this.assertRecordBudget(input);

    const record = JSON.parse(
      canonicalize(input)
    ) as SignedAudit;

    this.assertPayloadBudget(record);

    return record;
  }

  private readRecords(
    chainId: string
  ): SignedAudit[] {
    if (!this.validChain(chainId)) {
      throw new Error(
        "Invalid historical chain identifier"
      );
    }

    const records: SignedAudit[] = [];

    let totalBytes = 2;

    const rows = this.db.prepare(`
      SELECT
        sequence,
        length(CAST(record AS BLOB)) AS record_bytes,
        CASE
          WHEN typeof(record) = 'text'
            AND length(CAST(record AS BLOB)) <= ?
          THEN record
          ELSE NULL
        END AS record,
        CASE
          WHEN typeof(record_digest) = 'text'
            AND length(CAST(record_digest AS BLOB)) = 64
          THEN record_digest
          ELSE NULL
        END AS record_digest
      FROM audit_history
      WHERE chain_id = ?
      ORDER BY sequence
      LIMIT ?
    `).iterate(
      this.limits.maxRecordBytes,
      chainId,
      Math.min(
        this.limits.maxHistoryRecords + 1,
        Number.MAX_SAFE_INTEGER
      )
    );

    for (const row of rows) {
      const index = records.length;

      if (
        index >= this.limits.maxHistoryRecords
      ) {
        throw new Error(
          "Historical record limit exceeded"
        );
      }

      if (
        Number(row.sequence) !== index
      ) {
        throw new Error(
          "Invalid historical sequence"
        );
      }

      const recordBytes = Number(
        row.record_bytes
      );

      if (
        !Number.isSafeInteger(recordBytes) ||
        recordBytes <= 0 ||
        recordBytes > this.limits.maxRecordBytes ||
        typeof row.record !== "string" ||
        !this.validHead(row.record_digest)
      ) {
        throw new Error(
          "Stored record resource limit exceeded"
        );
      }

      totalBytes += recordBytes;

      if (index > 0) {
        totalBytes++;
      }

      if (
        totalBytes > this.limits.maxHistoryBytes
      ) {
        throw new Error(
          "Historical byte limit exceeded"
        );
      }

      const serialized = row.record;

      const record = JSON.parse(
        serialized
      ) as SignedAudit;

      const measuredBytes = this.assertPayloadBudget(record);

      // The bounded canonical record bytes are identical to the stored text.
      // Hash them directly (digest(record) == SHA256(canonicalize(record))).
      // The measured byte count must also agree with SQLite's raw byte count.
      // Never derive a trusted digest from the database-supplied digest itself.
      if (
        measuredBytes !== recordBytes ||
        Buffer.byteLength(serialized, "utf8") !== recordBytes ||
        canonicalize(record) !== serialized ||
        createHash("sha256").update(serialized, "utf8").digest("hex") !== row.record_digest
      ) {
        throw new Error(
          "Historical record integrity failure"
        );
      }

      records.push(record);
    }

    // Each record's full structural/byte budget was checked above; raw and
    // measured canonical bytes were required to match. The dense array is
    // constructed here, and the cumulative []/comma overhead and length were
    // already checked while scanning. A second whole-history traversal would
    // repeat the identical storage budget, not add an independent check.
    return records;
  }

  readCheckpoint(
    chainId: string
  ): AuditCheckpoint | null {
    if (!this.validChain(chainId)) {
      return null;
    }

    const row = this.db.prepare(`
      SELECT
        length,
        CASE
          WHEN typeof(head) = 'text'
            AND length(CAST(head AS BLOB)) = 64
          THEN head
          ELSE NULL
        END AS head
      FROM history_checkpoints
      WHERE chain_id = ?
    `).get(chainId);

    if (!row) {
      return null;
    }

    const length = Number(row.length);

    if (
      !this.validLength(length) ||
      !this.validHead(row.head)
    ) {
      throw new Error(
        "Invalid stored checkpoint"
      );
    }

    return {
      length,
      head: row.head
    };
  }

  private transaction<T>(
    operation: () => T,
    mode: "write" | "read" = "write"
  ): T {
    // Only restore uses a deferred read transaction. Its checkpoint and rows
    // share one SQLite snapshot; every mutation still acquires the write lock
    // before authorization and retains the original commit/rollback behavior.
    this.db.exec(mode === "read" ? "BEGIN DEFERRED" : "BEGIN IMMEDIATE");

    try {
      const result = operation();

      this.db.exec("COMMIT");

      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");

      throw error;
    }
  }

  private insertRecord(
    chainId: string,
    sequence: number,
    record: SignedAudit
  ): void {
    this.assertPayloadBudget(record);

    const inserted = this.db.prepare(`
      INSERT INTO audit_history (
        chain_id,
        sequence,
        record,
        record_digest
      )
      VALUES (?, ?, ?, ?)
    `).run(
      chainId,
      sequence,
      canonicalize(record),
      digest(record)
    );

    if (Number(inserted.changes) !== 1) {
      throw new Error(
        "Historical record insertion failed"
      );
    }
  }

  private verifyStoredState(
    chainId: string,
    trustedKey: KeyObject,
    expectedLength: number,
    expectedHead: string
  ): void {
    const checkpoint =
      this.readCheckpoint(chainId);

    if (
      checkpoint === null ||
      checkpoint.length !== expectedLength ||
      checkpoint.head !== expectedHead
    ) {
      throw new Error(
        "Stored checkpoint mismatch"
      );
    }

    const records = this.readRecords(
      chainId
    );

    if (
      records.length !== expectedLength ||
      !verifyLineage(
        records,
        chainId,
        trustedKey,
        expectedHead
      )
    ) {
      throw new Error(
        "Stored history verification failed"
      );
    }
  }

  initialize(
    input: SignedAudit,
    trust: TrustedGenesis
  ): boolean {
    try {
      if (
        !this.validChain(trust.chainId) ||
        !this.validHead(trust.expectedHead)
      ) {
        return false;
      }

      const record = this.copyRecord(input);

      this.assertHistoryBudget([record]);

      if (
        !verifyLineage(
          [record],
          trust.chainId,
          trust.publicKey,
          trust.expectedHead
        )
      ) {
        return false;
      }

      return this.transaction(() => {
        if (
          this.readCheckpoint(
            trust.chainId
          ) !== null ||
          this.readRecords(
            trust.chainId
          ).length !== 0
        ) {
          return false;
        }

        this.insertRecord(
          trust.chainId,
          0,
          record
        );

        const inserted = this.db.prepare(`
          INSERT INTO history_checkpoints (
            chain_id,
            length,
            head
          )
          VALUES (?, ?, ?)
        `).run(
          trust.chainId,
          1,
          trust.expectedHead
        );

        if (Number(inserted.changes) !== 1) {
          throw new Error(
            "Genesis checkpoint insertion failed"
          );
        }

        this.verifyStoredState(
          trust.chainId,
          trust.publicKey,
          1,
          trust.expectedHead
        );

        return true;
      });
    } catch {
      return false;
    }
  }

  append(
    chainId: string,
    input: SignedAudit,
    trustedKey: KeyObject,
    expectedHead: string
  ): boolean {
    try {
      if (
        !this.validChain(chainId) ||
        !this.validHead(expectedHead)
      ) {
        return false;
      }

      const record = this.copyRecord(input);

      return this.transaction(() => {
        const checkpoint =
          this.readCheckpoint(chainId);

        if (
          checkpoint === null ||
          checkpoint.head !== expectedHead ||
          checkpoint.length >=
            this.limits.maxHistoryRecords
        ) {
          return false;
        }

        const records = this.readRecords(
          chainId
        );

        if (
          records.length !== checkpoint.length ||
          !verifyLineage(
            records,
            chainId,
            trustedKey,
            checkpoint.head
          )
        ) {
          return false;
        }

        const nextHead = digest(record);

        const nextRecords = [
          ...records,
          record
        ];

        this.assertHistoryBudget(
          nextRecords
        );

        if (
          !verifyLineage(
            nextRecords,
            chainId,
            trustedKey,
            nextHead
          )
        ) {
          return false;
        }

        this.persistAppend(chainId, checkpoint, record, nextHead, trustedKey);

        return true;
      });
    } catch {
      return false;
    }
  }

  /**
   * Append only after authenticating the entire projected lineage and every
   * nested signed snapshot within the same write transaction. Never accepts
   * a caller-supplied "already verified" flag or cached checkpoint proof.
   * PERSISTED is internal transaction success, not post-commit confirmation.
   */
  appendAuthenticated(
    input: SignedAudit,
    trust: AuditAppendTrust,
    runtimeLimits: AuditRuntimeLimits
  ): TransactionAppendResult {
    const reject = (reason: string): TransactionAppendResult =>
      Object.freeze({ status: "REJECTED", reason });
    let attempted = false;

    try {
      if (!validAuditRuntimeLimits(runtimeLimits)) {
        return reject("Invalid audit runtime resource limits");
      }
      const limits = Object.freeze({ ...runtimeLimits });
      const config = Object.freeze({
        chainId: trust.chainId,
        expectedHead: trust.expectedHead,
        lineageKey: trust.lineageKey,
        snapshotKey: trust.snapshotKey
      });

      if (
        !this.validChain(config.chainId) ||
        checkAuditChainId(config.chainId, limits).status !== "WITHIN_LIMITS" ||
        !this.validHead(config.expectedHead) ||
        config.lineageKey.type !== "public" ||
        config.lineageKey.asymmetricKeyType !== "ed25519" ||
        config.snapshotKey.type !== "public" ||
        config.snapshotKey.asymmetricKeyType !== "ed25519"
      ) {
        return reject("Invalid append trust configuration");
      }

      // Capture a detached record under both limit profiles; no input reference
      // is reused after verification. The writer also bounds the original input.
      const candidateBudget = checkAuditRecordLimits(input, limits);
      if (candidateBudget.status !== "WITHIN_LIMITS") {
        return reject(`Candidate resource limit: ${candidateBudget.code}`);
      }
      const record = Object.freeze(this.copyRecord(input));

      return this.transaction(() => {
        const checkpoint = this.readCheckpoint(config.chainId);
        if (checkpoint === null || checkpoint.head !== config.expectedHead) {
          return reject("Existing history could not be authenticated");
        }
        if (checkpoint.length >= this.limits.maxHistoryRecords ||
            checkpoint.length >= limits.maxHistoryRecords) {
          return reject("Historical record limit reached");
        }

        const records = this.readRecords(config.chainId);
        const last = records[records.length - 1];
        if (records.length !== checkpoint.length ||
            !last || digest(last) !== config.expectedHead) {
          return reject("Existing history could not be authenticated");
        }

        const nextRecords = [...records, record];
        const historyBudget = checkAuditHistoryLimits(nextRecords, limits);
        if (historyBudget.status !== "WITHIN_LIMITS") {
          return reject(`Projected history limit: ${historyBudget.code}`);
        }
        this.assertHistoryBudget(nextRecords);

        // Authenticating the projected lineage from genesis verifies the prefix
        // and candidate together. The independent old-head check above binds
        // that prefix to the externally supplied trust anchor.
        const head = digest(record);
        if (!verifyLineage(nextRecords, config.chainId, config.lineageKey, head)) {
          return reject("Candidate or historical lineage verification failed");
        }

        let snapshotDigest: string | undefined;
        for (let sequence = 0; sequence < nextRecords.length; sequence++) {
          const entry = reconstructAuditEntry(nextRecords[sequence]!, sequence, config, limits);
          if (entry === null) {
            return reject(sequence === records.length
              ? "Candidate snapshot verification failed"
              : "Existing history could not be authenticated");
          }
          if (sequence === records.length) snapshotDigest = entry.snapshot.digest;
        }
        if (snapshotDigest === undefined) {
          return reject("Candidate snapshot verification failed");
        }

        // Mark an attempted write *before* the mutation, so post-insertion,
        // rollback/commit and read-back failures are never reported as success.
        attempted = true;
        this.persistAppend(config.chainId, checkpoint, record, head, config.lineageKey);
        return Object.freeze({
          status: "PERSISTED" as const,
          sequence: records.length,
          head,
          snapshotDigest
        });
      });
    } catch {
      return attempted
        ? Object.freeze({ status: "UNCONFIRMED" as const, reason: "Append persistence was not confirmed" })
        : reject("Append transaction verification failed");
    }
  }

  private persistAppend(
    chainId: string,
    checkpoint: AuditCheckpoint,
    record: SignedAudit,
    nextHead: string,
    trustedKey: KeyObject
  ): void {
    this.insertRecord(chainId, checkpoint.length, record);
    const updated = this.db.prepare(`
      UPDATE history_checkpoints
      SET length = ?, head = ?
      WHERE chain_id = ?
        AND length = ?
        AND head = ?
    `).run(
      checkpoint.length + 1,
      nextHead,
      chainId,
      checkpoint.length,
      checkpoint.head
    );
    if (Number(updated.changes) !== 1) {
      throw new Error("Checkpoint update conflict");
    }

    // Full read-back inside the transaction is intentional: SQL triggers or
    // storage faults may have mutated existing rows as well as the candidate.
    this.verifyStoredState(chainId, trustedKey, checkpoint.length + 1, nextHead);
  }

  restore(
    chainId: string,
    trustedKey: KeyObject,
    trustedHead: string
  ): readonly SignedAudit[] | null {
    try {
      if (
        !this.validChain(chainId) ||
        !this.validHead(trustedHead)
      ) {
        return null;
      }

      return this.transaction(() => {
        const checkpoint =
          this.readCheckpoint(chainId);

        if (
          checkpoint === null ||
          checkpoint.head !== trustedHead
        ) {
          return null;
        }

        const records = this.readRecords(
          chainId
        );

        if (
          records.length !== checkpoint.length ||
          !verifyLineage(
            records,
            chainId,
            trustedKey,
            trustedHead
          )
        ) {
          return null;
        }

        return Object.freeze(
          records.map(
            record => Object.freeze(record)
          )
        );
      }, "read");
    } catch {
      return null;
    }
  }

  close(): void {
    this.db.close();
  }
}
