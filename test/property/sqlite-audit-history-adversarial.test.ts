
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  mkdtempSync,
  rmSync,
  copyFileSync
} from "node:fs";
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

const unauthorized =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-integrity";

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

  const third = appendAudit(
    chainId,
    2,
    second,
    { value: 30 },
    privateKey
  );

  return {
    first,
    second,
    third,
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
    join(tmpdir(), "tmo-integrity-")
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

function mutate(
  path: string,
  sql: string,
  ...parameters: Array<string | number>
): void {
  const db = new DatabaseSync(path);

  try {
    db.prepare(sql).run(...parameters);
  } finally {
    db.close();
  }
}

function withHistory(
  run: (
    store: SqliteAuditHistory,
    path: string,
    h: ReturnType<typeof history>
  ) => void
): void {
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

      run(store, path, h);
    } finally {
      store.close();
    }
  });
}

describe("adversarial durable audit integrity", () => {
  it("rejects corrupted serialized records", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `UPDATE audit_history
         SET record = ?
         WHERE chain_id = ? AND sequence = 1`,
        "{}",
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("rejects corrupted record digests", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `UPDATE audit_history
         SET record_digest = ?
         WHERE chain_id = ? AND sequence = 1`,
        "0".repeat(64),
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("rejects modified content with recomputed digest", () => {
    withHistory((store, path, h) => {
      const modified = {
        ...h.second,
        payload: canonicalize({
          chainId,
          sequence: 1,
          previous: digest(h.first),
          data: { value: 999 }
        })
      };

      mutate(
        path,
        `UPDATE audit_history
         SET record = ?, record_digest = ?
         WHERE chain_id = ? AND sequence = 1`,
        canonicalize(modified),
        digest(modified),
        chainId
      );

      mutate(
        path,
        `UPDATE history_checkpoints
         SET head = ?
         WHERE chain_id = ?`,
        digest(modified),
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(modified)
        )
      ).toBeNull();
    });
  });

  it("rejects records signed by an unauthorized key", () => {
    withHistory((store, path, h) => {
      const forged = appendAudit(
        chainId,
        1,
        h.first,
        { value: 999 },
        unauthorized.privateKey
      );

      mutate(
        path,
        `UPDATE audit_history
         SET record = ?, record_digest = ?
         WHERE chain_id = ? AND sequence = 1`,
        canonicalize(forged),
        digest(forged),
        chainId
      );

      mutate(
        path,
        `UPDATE history_checkpoints
         SET head = ?
         WHERE chain_id = ?`,
        digest(forged),
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(forged)
        )
      ).toBeNull();
    });
  });

  it("rejects missing historical records", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `DELETE FROM audit_history
         WHERE chain_id = ? AND sequence = 0`,
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("rejects unexpected sequence gaps", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `UPDATE audit_history
         SET sequence = 5
         WHERE chain_id = ? AND sequence = 1`,
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("rejects inconsistent checkpoint lengths", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `UPDATE history_checkpoints
         SET length = 100
         WHERE chain_id = ?`,
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("rejects missing checkpoints", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `DELETE FROM history_checkpoints
         WHERE chain_id = ?`,
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(false);
    });
  });

  it("rejects append to corrupted historical state", () => {
    withHistory((store, path, h) => {
      mutate(
        path,
        `UPDATE audit_history
         SET record_digest = ?
         WHERE chain_id = ? AND sequence = 0`,
        "0".repeat(64),
        chainId
      );

      expect(
        store.append(
          chainId,
          h.third,
          publicKey,
          digest(h.second)
        )
      ).toBe(false);

      expect(store.readCheckpoint(chainId)).toEqual({
        length: 2,
        head: digest(h.second)
      });
    });
  });

  it("rejects signed alternative history against trusted head", () => {
    withHistory((store, path, h) => {
      const alternative = appendAudit(
        chainId,
        1,
        h.first,
        { value: 999 },
        privateKey
      );

      mutate(
        path,
        `UPDATE audit_history
         SET record = ?, record_digest = ?
         WHERE chain_id = ? AND sequence = 1`,
        canonicalize(alternative),
        digest(alternative),
        chainId
      );

      mutate(
        path,
        `UPDATE history_checkpoints
         SET head = ?
         WHERE chain_id = ?`,
        digest(alternative),
        chainId
      );

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });

  it("detects database rollback against a newer trusted head", () => {
    withDatabase(path => {
      const h = history();
      const backup = `${path}.backup`;

      const initial = new SqliteAuditHistory(path);

      try {
        expect(
          initial.initialize(h.first, h.trust)
        ).toBe(true);
      } finally {
        initial.close();
      }

      copyFileSync(path, backup);

      const advanced = new SqliteAuditHistory(path);

      try {
        expect(
          advanced.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(true);
      } finally {
        advanced.close();
      }

      const trustedHead = digest(h.second);

      copyFileSync(backup, path);

      const rolledBack = new SqliteAuditHistory(path);

      try {
        expect(
          rolledBack.restore(
            chainId,
            publicKey,
            trustedHead
          )
        ).toBeNull();

        // An old trusted head cannot establish freshness.
        expect(
          rolledBack.restore(
            chainId,
            publicKey,
            digest(h.first)
          )
        ).toEqual([h.first]);
      } finally {
        rolledBack.close();
      }
    });
  });

  it("isolates independent chain identities", () => {
    withHistory((store, _path, h) => {
      const otherChain = "synthetic-independent";

      const other = appendAudit(
        otherChain,
        0,
        null,
        { value: 100 },
        privateKey
      );

      expect(
        store.initialize(other, {
          chainId: otherChain,
          expectedHead: digest(other),
          publicKey
        })
      ).toBe(true);

      expect(
        store.restore(
          otherChain,
          publicKey,
          digest(other)
        )
      ).toEqual([other]);

      expect(
        store.restore(
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toEqual([h.first, h.second]);

      expect(
        store.restore(
          otherChain,
          publicKey,
          digest(h.second)
        )
      ).toBeNull();
    });
  });
});
