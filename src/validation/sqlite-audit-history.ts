
import { DatabaseSync } from "node:sqlite";
import type { KeyObject } from "node:crypto";

import {
  canonicalize,
  digest
} from "./canonical.js";

import {
  verifyLineage
} from "./audit-lineage.js";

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

  constructor(path: string) {
    this.db = new DatabaseSync(path);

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
  }

  private readRecords(
    chainId: string
  ): SignedAudit[] {
    const rows = this.db.prepare(`
      SELECT sequence, record, record_digest
      FROM audit_history
      WHERE chain_id = ?
      ORDER BY sequence
    `).all(chainId);

    return rows.map((row, index) => {
      if (Number(row.sequence) !== index) {
        throw new Error("Invalid historical sequence");
      }

      const serialized = String(row.record);
      const record = JSON.parse(serialized) as SignedAudit;

      if (
        canonicalize(record) !== serialized ||
        digest(record) !== row.record_digest
      ) {
        throw new Error("Historical record integrity failure");
      }

      return record;
    });
  }

  readCheckpoint(
    chainId: string
  ): AuditCheckpoint | null {
    const row = this.db.prepare(`
      SELECT length, head
      FROM history_checkpoints
      WHERE chain_id = ?
    `).get(chainId);

    return row
      ? {
          length: Number(row.length),
          head: String(row.head)
        }
      : null;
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
      throw new Error("Historical record insertion failed");
    }
  }

  private verifyStoredState(
    chainId: string,
    trustedKey: KeyObject,
    expectedLength: number,
    expectedHead: string
  ): void {
    const checkpoint = this.readCheckpoint(chainId);

    if (
      checkpoint === null ||
      checkpoint.length !== expectedLength ||
      checkpoint.head !== expectedHead
    ) {
      throw new Error("Stored checkpoint mismatch");
    }

    const records = this.readRecords(chainId);

    if (
      records.length !== expectedLength ||
      !verifyLineage(
        records,
        chainId,
        trustedKey,
        expectedHead
      )
    ) {
      throw new Error("Stored history verification failed");
    }
  }

  initialize(
    input: SignedAudit,
    trust: TrustedGenesis
  ): boolean {
    try {
      const record = JSON.parse(
        canonicalize(input)
      ) as SignedAudit;

      if (
        !trust.chainId.trim() ||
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
          this.readCheckpoint(trust.chainId) !== null ||
          this.readRecords(trust.chainId).length !== 0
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
          throw new Error("Genesis checkpoint insertion failed");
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
      const record = JSON.parse(
        canonicalize(input)
      ) as SignedAudit;

      return this.transaction(() => {
        const checkpoint = this.readCheckpoint(chainId);

        if (
          checkpoint === null ||
          checkpoint.head !== expectedHead
        ) {
          return false;
        }

        const records = this.readRecords(chainId);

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
        const nextRecords = [...records, record];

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
          throw new Error("Checkpoint update conflict");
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
      return this.transaction(() => {
        const checkpoint = this.readCheckpoint(chainId);

        if (
          checkpoint === null ||
          checkpoint.head !== trustedHead
        ) {
          return null;
        }

        const records = this.readRecords(chainId);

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
          records.map(record => Object.freeze(record))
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
