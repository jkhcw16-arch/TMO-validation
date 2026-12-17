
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
  digest
} from "../../src/validation/canonical";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-recovery";

function history() {
  const first = appendAudit(
    chainId,
    0,
    null,
    { value: 10 },
    privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    { value: 20 },
    privateKey
  );

  return {
    first,
    second,
    trust: {
      chainId,
      expectedHead: digest(first),
      publicKey
    }
  };
}

function withDatabase(
  run: (path: string) => void
): void {
  const directory = mkdtempSync(
    join(tmpdir(), "tmo-recovery-")
  );

  try {
    run(join(directory, "history.db"));
  } finally {
    rmSync(directory, {
      recursive: true,
      force: true
    });
  }
}

function execute(
  path: string,
  sql: string
): void {
  const db = new DatabaseSync(path);

  try {
    db.exec(sql);
  } finally {
    db.close();
  }
}

function countRecords(path: string): number {
  const db = new DatabaseSync(path);

  try {
    const row = db.prepare(`
      SELECT COUNT(*) AS total
      FROM audit_history
      WHERE chain_id = ?
    `).get(chainId);

    return Number(row?.total);
  } finally {
    db.close();
  }
}

describe("durable audit transaction recovery", () => {
  it("rolls back genesis when checkpoint insertion fails", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        execute(path, `
          CREATE TRIGGER fail_genesis
          BEFORE INSERT ON history_checkpoints
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          store.initialize(h.first, h.trust)
        ).toBe(false);

        expect(
          store.readCheckpoint(chainId)
        ).toBeNull();

        expect(countRecords(path)).toBe(0);
      } finally {
        store.close();
      }
    });
  });

  it("recovers genesis after failure removal", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        execute(path, `
          CREATE TRIGGER fail_genesis
          BEFORE INSERT ON history_checkpoints
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          store.initialize(h.first, h.trust)
        ).toBe(false);

        execute(path, "DROP TRIGGER fail_genesis");

        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);

        expect(countRecords(path)).toBe(1);

        expect(store.readCheckpoint(chainId)).toEqual({
          length: 1,
          head: digest(h.first)
        });
      } finally {
        store.close();
      }
    });
  });

  it("rolls back append when checkpoint update fails", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);

        execute(path, `
          CREATE TRIGGER fail_checkpoint
          BEFORE UPDATE ON history_checkpoints
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          store.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);

        expect(countRecords(path)).toBe(1);

        expect(store.readCheckpoint(chainId)).toEqual({
          length: 1,
          head: digest(h.first)
        });
      } finally {
        store.close();
      }
    });
  });

  it("rolls back when checkpoint update is ignored", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);

        execute(path, `
          CREATE TRIGGER ignore_checkpoint
          BEFORE UPDATE ON history_checkpoints
          BEGIN
            SELECT RAISE(IGNORE);
          END;
        `);

        expect(
          store.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);

        expect(countRecords(path)).toBe(1);

        expect(store.readCheckpoint(chainId)).toEqual({
          length: 1,
          head: digest(h.first)
        });
      } finally {
        store.close();
      }
    });
  });

  it("preserves checkpoint when record insertion fails", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);

        execute(path, `
          CREATE TRIGGER fail_record
          BEFORE INSERT ON audit_history
          WHEN NEW.sequence > 0
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          store.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);

        expect(countRecords(path)).toBe(1);

        expect(store.readCheckpoint(chainId)).toEqual({
          length: 1,
          head: digest(h.first)
        });
      } finally {
        store.close();
      }
    });
  });

  it("permits retry after transaction rollback", () => {
    withDatabase(path => {
      const store = new SqliteAuditHistory(path);
      const h = history();

      try {
        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);

        execute(path, `
          CREATE TRIGGER fail_checkpoint
          BEFORE UPDATE ON history_checkpoints
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          store.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);

        execute(
          path,
          "DROP TRIGGER fail_checkpoint"
        );

        expect(
          store.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(true);

        expect(countRecords(path)).toBe(2);

        expect(store.readCheckpoint(chainId)).toEqual({
          length: 2,
          head: digest(h.second)
        });
      } finally {
        store.close();
      }
    });
  });

  it("restores the committed prefix after reopening", () => {
    withDatabase(path => {
      const h = history();
      const initial = new SqliteAuditHistory(path);

      try {
        expect(
          initial.initialize(h.first, h.trust)
        ).toBe(true);

        execute(path, `
          CREATE TRIGGER fail_checkpoint
          BEFORE UPDATE ON history_checkpoints
          BEGIN
            SELECT RAISE(ABORT, 'Injected failure');
          END;
        `);

        expect(
          initial.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);
      } finally {
        initial.close();
      }

      const reopened = new SqliteAuditHistory(path);

      try {
        expect(
          reopened.restore(
            chainId,
            publicKey,
            digest(h.first)
          )
        ).toEqual([h.first]);

        expect(countRecords(path)).toBe(1);

        execute(
          path,
          "DROP TRIGGER fail_checkpoint"
        );

        expect(
          reopened.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(true);
      } finally {
        reopened.close();
      }
    });
  });

  it("rolls back an uncommitted database transaction on close", () => {
    withDatabase(path => {
      const h = history();
      const initial = new SqliteAuditHistory(path);

      try {
        expect(
          initial.initialize(h.first, h.trust)
        ).toBe(true);
      } finally {
        initial.close();
      }

      const interrupted = new DatabaseSync(path);

      try {
        interrupted.exec("BEGIN IMMEDIATE");

        interrupted.prepare(`
          DELETE FROM audit_history
          WHERE chain_id = ?
        `).run(chainId);

        interrupted.prepare(`
          DELETE FROM history_checkpoints
          WHERE chain_id = ?
        `).run(chainId);
      } finally {
        interrupted.close();
      }

      const reopened = new SqliteAuditHistory(path);

      try {
        expect(
          reopened.restore(
            chainId,
            publicKey,
            digest(h.first)
          )
        ).toEqual([h.first]);

        expect(countRecords(path)).toBe(1);
      } finally {
        reopened.close();
      }
    });
  });

  it("rejects stale writes from a second connection", () => {
    withDatabase(path => {
      const h = history();

      const first = new SqliteAuditHistory(path);
      const second = new SqliteAuditHistory(path);

      try {
        expect(
          first.initialize(h.first, h.trust)
        ).toBe(true);

        expect(
          first.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(true);

        expect(
          second.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(false);

        expect(
          second.restore(
            chainId,
            publicKey,
            digest(h.second)
          )
        ).toEqual([h.first, h.second]);

        expect(countRecords(path)).toBe(2);
      } finally {
        first.close();
        second.close();
      }
    });
  });

  it("rejects writes after the store is closed", () => {
    withDatabase(path => {
      const h = history();
      const store = new SqliteAuditHistory(path);

      try {
        expect(
          store.initialize(h.first, h.trust)
        ).toBe(true);
      } finally {
        store.close();
      }

      expect(
        store.append(
          chainId,
          h.second,
          publicKey,
          digest(h.first)
        )
      ).toBe(false);

      const reopened = new SqliteAuditHistory(path);

      try {
        expect(
          reopened.restore(
            chainId,
            publicKey,
            digest(h.first)
          )
        ).toEqual([h.first]);
      } finally {
        reopened.close();
      }
    });
  });
});
