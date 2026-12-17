
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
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
  canonicalize,
  digest
} from "../../src/validation/canonical";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-crash-recovery";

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
    join(tmpdir(), "tmo-crash-")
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

function terminateProcess(
  path: string,
  operation: string,
  args: string[] = []
): void {
  const script = `
    import { DatabaseSync } from "node:sqlite";
    import { writeSync } from "node:fs";

    const path = process.argv[1];
    const args = process.argv.slice(2);

    const db = new DatabaseSync(path);

    db.exec("PRAGMA synchronous = FULL");
    db.exec("PRAGMA busy_timeout = 5000");

    ${operation}

    writeSync(1, "CRASH_POINT_REACHED");

    process.kill(process.pid, "SIGKILL");
  `;

  const result = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      script,
      path,
      ...args
    ],
    {
      encoding: "utf8",
      timeout: 15000
    }
  );

  expect(result.error).toBeUndefined();
  expect(result.stdout).toContain(
    "CRASH_POINT_REACHED"
  );
  expect(result.signal).toBe("SIGKILL");
}

describe.skipIf(process.platform === "win32")(
  "durable audit abrupt process recovery",
  () => {
    it("recovers after termination during record insertion", () => {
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

        terminateProcess(
          path,
          `
            db.exec("BEGIN IMMEDIATE");

            db.prepare(
              "INSERT INTO audit_history " +
              "(chain_id, sequence, record, record_digest) " +
              "VALUES (?, ?, ?, ?)"
            ).run(args[0], 1, args[1], args[2]);
          `,
          [
            chainId,
            canonicalize(h.second),
            digest(h.second)
          ]
        );

        const reopened = new SqliteAuditHistory(path);

        try {
          expect(
            reopened.restore(
              chainId,
              publicKey,
              digest(h.first)
            )
          ).toEqual([h.first]);

          expect(
            reopened.readCheckpoint(chainId)
          ).toEqual({
            length: 1,
            head: digest(h.first)
          });
        } finally {
          reopened.close();
        }
      });
    }, 20000);

    it("recovers after termination during checkpoint update", () => {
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

        terminateProcess(
          path,
          `
            db.exec("BEGIN IMMEDIATE");

            db.prepare(
              "UPDATE history_checkpoints " +
              "SET length = 2, head = ? " +
              "WHERE chain_id = ?"
            ).run(args[1], args[0]);
          `,
          [
            chainId,
            digest(h.second)
          ]
        );

        const reopened = new SqliteAuditHistory(path);

        try {
          expect(
            reopened.readCheckpoint(chainId)
          ).toEqual({
            length: 1,
            head: digest(h.first)
          });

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
    }, 20000);

    it("rolls back both uncommitted record and checkpoint", () => {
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

        terminateProcess(
          path,
          `
            db.exec("BEGIN IMMEDIATE");

            db.prepare(
              "INSERT INTO audit_history " +
              "(chain_id, sequence, record, record_digest) " +
              "VALUES (?, ?, ?, ?)"
            ).run(args[0], 1, args[1], args[2]);

            db.prepare(
              "UPDATE history_checkpoints " +
              "SET length = 2, head = ? " +
              "WHERE chain_id = ?"
            ).run(args[2], args[0]);
          `,
          [
            chainId,
            canonicalize(h.second),
            digest(h.second)
          ]
        );

        const reopened = new SqliteAuditHistory(path);

        try {
          expect(
            reopened.restore(
              chainId,
              publicKey,
              digest(h.first)
            )
          ).toEqual([h.first]);

          expect(
            reopened.append(
              chainId,
              h.second,
              publicKey,
              digest(h.first)
            )
          ).toBe(true);

          expect(
            reopened.restore(
              chainId,
              publicKey,
              digest(h.second)
            )
          ).toEqual([h.first, h.second]);
        } finally {
          reopened.close();
        }
      });
    }, 20000);

    it("preserves committed records after abrupt termination", () => {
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

        terminateProcess(
          path,
          `
            db.exec("BEGIN IMMEDIATE");

            db.prepare(
              "INSERT INTO audit_history " +
              "(chain_id, sequence, record, record_digest) " +
              "VALUES (?, ?, ?, ?)"
            ).run(args[0], 1, args[1], args[2]);

            db.prepare(
              "UPDATE history_checkpoints " +
              "SET length = 2, head = ? " +
              "WHERE chain_id = ?"
            ).run(args[2], args[0]);

            db.exec("COMMIT");
          `,
          [
            chainId,
            canonicalize(h.second),
            digest(h.second)
          ]
        );

        const reopened = new SqliteAuditHistory(path);

        try {
          expect(
            reopened.restore(
              chainId,
              publicKey,
              digest(h.second)
            )
          ).toEqual([h.first, h.second]);

          expect(
            reopened.readCheckpoint(chainId)
          ).toEqual({
            length: 2,
            head: digest(h.second)
          });

          expect(
            reopened.append(
              chainId,
              h.second,
              publicKey,
              digest(h.first)
            )
          ).toBe(false);
        } finally {
          reopened.close();
        }
      });
    }, 20000);

    it("preserves committed history after interrupted deletion", () => {
      withDatabase(path => {
        const h = history();
        const store = new SqliteAuditHistory(path);

        try {
          expect(
            store.initialize(h.first, h.trust)
          ).toBe(true);

          expect(
            store.append(
              chainId,
              h.second,
              publicKey,
              digest(h.first)
            )
          ).toBe(true);
        } finally {
          store.close();
        }

        terminateProcess(
          path,
          `
            db.exec("BEGIN IMMEDIATE");

            db.prepare(
              "DELETE FROM audit_history " +
              "WHERE chain_id = ?"
            ).run(args[0]);

            db.prepare(
              "DELETE FROM history_checkpoints " +
              "WHERE chain_id = ?"
            ).run(args[0]);
          `,
          [chainId]
        );

        const reopened = new SqliteAuditHistory(path);

        try {
          expect(
            reopened.restore(
              chainId,
              publicKey,
              digest(h.second)
            )
          ).toEqual([h.first, h.second]);

          expect(
            reopened.readCheckpoint(chainId)
          ).toEqual({
            length: 2,
            head: digest(h.second)
          });
        } finally {
          reopened.close();
        }
      });
    }, 20000);
  }
);
