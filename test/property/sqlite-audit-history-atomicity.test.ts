
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  SqliteAuditHistory
} from "../../src/validation/sqlite-audit-history";

import {
  appendAudit
} from "../../src/validation/audit-lineage";

import {
  signSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  digest
} from "../../src/validation/canonical";

const lineage =
  generateKeyPairSync("ed25519");

const snapshot =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-atomicity";

function fixture() {
  const first = appendAudit(
    chainId,
    0,
    null,
    signSnapshot(
      { value: 10 },
      snapshot.privateKey
    ),
    lineage.privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    signSnapshot(
      { value: 20 },
      snapshot.privateKey
    ),
    lineage.privateKey
  );

  const trust = {
    chainId,
    publicKey: lineage.publicKey,
    expectedHead: digest(first)
  };

  return {
    first,
    second,
    trust
  };
}

function withDatabase(
  run: (
    store: SqliteAuditHistory,
    db: DatabaseSync,
    f: ReturnType<typeof fixture>
  ) => void
): void {
  const directory = mkdtempSync(
    join(tmpdir(), "tmo-atomicity-")
  );

  const path = join(directory, "history.db");

  try {
    const store = new SqliteAuditHistory(path);

    try {
      const db = new DatabaseSync(path);

      try {
        db.exec("PRAGMA busy_timeout = 5000");
        run(store, db, fixture());
      } finally {
        db.close();
      }
    } finally {
      store.close();
    }
  } finally {
    rmSync(directory, {
      recursive: true,
      force: true
    });
  }
}

function recordCount(
  db: DatabaseSync
): number {
  const row = db.prepare(`
    SELECT COUNT(*) AS total
    FROM audit_history
    WHERE chain_id = ?
  `).get(chainId);

  return Number(row?.total);
}

function checkpointCount(
  db: DatabaseSync
): number {
  const row = db.prepare(`
    SELECT COUNT(*) AS total
    FROM history_checkpoints
    WHERE chain_id = ?
  `).get(chainId);

  return Number(row?.total);
}

function expectEmpty(
  store: SqliteAuditHistory,
  db: DatabaseSync
): void {
  expect(recordCount(db)).toBe(0);
  expect(checkpointCount(db)).toBe(0);
  expect(store.readCheckpoint(chainId)).toBeNull();
}

function expectGenesis(
  store: SqliteAuditHistory,
  db: DatabaseSync,
  f: ReturnType<typeof fixture>
): void {
  expect(recordCount(db)).toBe(1);
  expect(checkpointCount(db)).toBe(1);

  expect(
    store.readCheckpoint(chainId)
  ).toEqual({
    length: 1,
    head: digest(f.first)
  });

  expect(
    store.restore(
      chainId,
      lineage.publicKey,
      digest(f.first)
    )
  ).toEqual([f.first]);
}

function initialize(
  store: SqliteAuditHistory,
  f: ReturnType<typeof fixture>
): void {
  expect(
    store.initialize(f.first, f.trust)
  ).toBe(true);
}

function append(
  store: SqliteAuditHistory,
  f: ReturnType<typeof fixture>
): boolean {
  return store.append(
    chainId,
    f.second,
    lineage.publicKey,
    digest(f.first)
  );
}

describe("audit storage atomicity invariants", () => {
  it("rolls back silently ignored genesis record insertion", () => {
    withDatabase((store, db, f) => {
      db.exec(`
        CREATE TRIGGER ignore_genesis_record
        BEFORE INSERT ON audit_history
        WHEN NEW.sequence = 0
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(
        store.initialize(f.first, f.trust)
      ).toBe(false);

      expectEmpty(store, db);
    });
  });

  it("rolls back silently ignored genesis checkpoint insertion", () => {
    withDatabase((store, db, f) => {
      db.exec(`
        CREATE TRIGGER ignore_genesis_checkpoint
        BEFORE INSERT ON history_checkpoints
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(
        store.initialize(f.first, f.trust)
      ).toBe(false);

      expectEmpty(store, db);
    });
  });

  it("rolls back silently ignored append insertion", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER ignore_append_record
        BEFORE INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("rolls back silently ignored checkpoint updates", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER ignore_checkpoint_update
        BEFORE UPDATE ON history_checkpoints
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("rejects genesis record corruption before commit", () => {
    withDatabase((store, db, f) => {
      db.exec(`
        CREATE TRIGGER corrupt_genesis_record
        AFTER INSERT ON audit_history
        WHEN NEW.sequence = 0
        BEGIN
          UPDATE audit_history
          SET record = '{}'
          WHERE chain_id = NEW.chain_id
            AND sequence = NEW.sequence;
        END;
      `);

      expect(
        store.initialize(f.first, f.trust)
      ).toBe(false);

      expectEmpty(store, db);
    });
  });

  it("rejects genesis checkpoint corruption before commit", () => {
    withDatabase((store, db, f) => {
      db.exec(`
        CREATE TRIGGER corrupt_genesis_checkpoint
        AFTER INSERT ON history_checkpoints
        BEGIN
          UPDATE history_checkpoints
          SET head = 'invalid-head'
          WHERE chain_id = NEW.chain_id;
        END;
      `);

      expect(
        store.initialize(f.first, f.trust)
      ).toBe(false);

      expectEmpty(store, db);
    });
  });

  it("rejects appended record corruption before commit", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER corrupt_appended_record
        AFTER INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          UPDATE audit_history
          SET record_digest = 'invalid-digest'
          WHERE chain_id = NEW.chain_id
            AND sequence = NEW.sequence;
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("rejects checkpoint length corruption before commit", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER corrupt_checkpoint_length
        AFTER UPDATE ON history_checkpoints
        WHEN NEW.length = 2
        BEGIN
          UPDATE history_checkpoints
          SET length = 3
          WHERE chain_id = NEW.chain_id;
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("rolls back deletion of an inserted historical record", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER delete_appended_record
        AFTER INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          DELETE FROM audit_history
          WHERE chain_id = NEW.chain_id
            AND sequence = NEW.sequence;
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("rolls back mutation of existing history during append", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER corrupt_existing_history
        AFTER INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          UPDATE audit_history
          SET record = '{}'
          WHERE chain_id = NEW.chain_id
            AND sequence = 0;
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);
    });
  });

  it("permits genesis retry after failed insertion is repaired", () => {
    withDatabase((store, db, f) => {
      db.exec(`
        CREATE TRIGGER temporary_genesis_failure
        BEFORE INSERT ON history_checkpoints
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(
        store.initialize(f.first, f.trust)
      ).toBe(false);

      expectEmpty(store, db);

      db.exec(`
        DROP TRIGGER temporary_genesis_failure;
      `);

      initialize(store, f);

      expectGenesis(store, db, f);
    });
  });

  it("permits append retry after rollback", () => {
    withDatabase((store, db, f) => {
      initialize(store, f);

      db.exec(`
        CREATE TRIGGER temporary_append_failure
        BEFORE INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          SELECT RAISE(IGNORE);
        END;
      `);

      expect(append(store, f)).toBe(false);

      expectGenesis(store, db, f);

      db.exec(`
        DROP TRIGGER temporary_append_failure;
      `);

      expect(append(store, f)).toBe(true);

      expect(recordCount(db)).toBe(2);
      expect(checkpointCount(db)).toBe(1);

      expect(
        store.readCheckpoint(chainId)
      ).toEqual({
        length: 2,
        head: digest(f.second)
      });

      expect(
        store.restore(
          chainId,
          lineage.publicKey,
          digest(f.second)
        )
      ).toEqual([
        f.first,
        f.second
      ]);
    });
  });
});
