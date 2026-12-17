
import { DatabaseSync } from "node:sqlite";
import type { KeyObject } from "node:crypto";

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
  ): void {
    const result = checkAuditRecordLimits(
      record,
      this.limits
    );

    if (result.status !== "WITHIN_LIMITS") {
      throw new Error(
        `Record resource limit: ${result.code}`
      );
    }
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
  ): void {
    if (
      record === null ||
      typeof record !== "object" ||
      typeof record.payload !== "string"
    ) {
      throw new Error(
        "Invalid signed record payload"
      );
    }

    this.assertRecordBudget(record);

    const payload = JSON.parse(
      record.payload
    );

    this.assertRecordBudget(payload);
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

      this.assertPayloadBudget(record);

      if (
        canonicalize(record) !== serialized ||
        digest(record) !== row.record_digest
      ) {
        throw new Error(
          "Historical record integrity failure"
        );
      }

      records.push(record);
    }

    this.assertHistoryBudget(records);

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
    operation: () => T
  ): T {
    this.db.exec("BEGIN IMMEDIATE");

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

        this.insertRecord(
          chainId,
          records.length,
          record
        );

        const updated = this.db.prepare(`
          UPDATE history_checkpoints
          SET length = ?, head = ?
          WHERE chain_id = ?
            AND length = ?
            AND head = ?
        `).run(
          nextRecords.length,
          nextHead,
          chainId,
          checkpoint.length,
          checkpoint.head
        );

        if (Number(updated.changes) !== 1) {
          throw new Error(
            "Checkpoint update conflict"
          );
        }

        this.verifyStoredState(
          chainId,
          trustedKey,
          nextRecords.length,
          nextHead
        );

        return true;
      });
    } catch {
      return false;
    }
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
      });
    } catch {
      return null;
    }
  }

  close(): void {
    this.db.close();
  }
}
