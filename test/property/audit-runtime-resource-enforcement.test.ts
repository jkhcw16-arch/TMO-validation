
import { describe, expect, it, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Buffer } from "node:buffer";

import {
  AuditRuntime
} from "../../src/validation/audit-runtime";

import {
  AuditRuntimeWriter
} from "../../src/validation/audit-runtime-writer";

import {
  SqliteAuditHistory
} from "../../src/validation/sqlite-audit-history";

import {
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  type AuditRuntimeLimits
} from "../../src/validation/audit-runtime-limits";

import {
  appendAudit
} from "../../src/validation/audit-lineage";

import {
  signSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  canonicalize,
  digest
} from "../../src/validation/canonical";

const lineage =
  generateKeyPairSync("ed25519");

const snapshot =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-resource-chain";

function limits(
  overrides: Partial<AuditRuntimeLimits> = {}
): AuditRuntimeLimits {
  return {
    ...DEFAULT_AUDIT_RUNTIME_LIMITS,
    ...overrides
  };
}

function fixture(
  value: unknown = { value: 10 }
) {
  const first = appendAudit(
    chainId,
    0,
    null,
    signSnapshot(
      value,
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
    lineageKey: lineage.publicKey,
    snapshotKey: snapshot.publicKey
  };

  const genesisTrust = {
    ...trust,
    expectedGenesisHead: digest(first)
  };

  const appendTrust = {
    ...trust,
    expectedHead: digest(first)
  };

  const storageTrust = {
    chainId,
    publicKey: lineage.publicKey,
    expectedHead: digest(first)
  };

  return {
    first,
    second,
    trust,
    genesisTrust,
    appendTrust,
    storageTrust
  };
}

function withStore(
  run: (store: SqliteAuditHistory) => void,
  configuration: AuditRuntimeLimits = limits()
): void {
  const store = new SqliteAuditHistory(
    ":memory:",
    configuration
  );

  try {
    run(store);
  } finally {
    store.close();
  }
}

function withDatabase(
  run: (
    store: SqliteAuditHistory,
    db: DatabaseSync
  ) => void,
  configuration: AuditRuntimeLimits = limits()
): void {
  const directory = mkdtempSync(
    join(tmpdir(), "tmo-resource-")
  );

  const path = join(directory, "history.db");

  try {
    const store = new SqliteAuditHistory(
      path,
      configuration
    );

    try {
      const db = new DatabaseSync(path);

      try {
        db.exec("PRAGMA busy_timeout = 5000");

        run(store, db);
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

function expectGenesis(
  store: SqliteAuditHistory,
  f: ReturnType<typeof fixture>
): void {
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

describe("integrated audit resource configuration", () => {
  it("rejects invalid runtime configuration", () => {
    withStore(store => {
      expect(() => new AuditRuntime(
        store,
        limits({ maxNodes: 0 })
      )).toThrow(TypeError);
    });
  });

  it("rejects invalid writer configuration", () => {
    withStore(store => {
      expect(() => new AuditRuntimeWriter(
        store,
        limits({ maxDepth: 129 })
      )).toThrow(TypeError);
    });
  });

  it("rejects invalid storage configuration", () => {
    expect(() => new SqliteAuditHistory(
      ":memory:",
      limits({ maxHistoryRecords: 0 })
    )).toThrow(TypeError);
  });

  it("retains runtime configuration independently of caller mutation", () => {
    withStore(store => {
      const f = fixture();

      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      const configuration = {
        ...limits(),
        maxHistoryRecords: 1
      };

      const runtime = new AuditRuntime(
        store,
        configuration
      );

      configuration.maxHistoryRecords = 10;

      expect(
        store.append(
          chainId,
          f.second,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBe(true);

      expect(
        runtime.reconstruct({
          ...f.trust,
          expectedHead: digest(f.second)
        }).status
      ).toBe("UNVERIFIED");
    });
  });
});

describe("runtime reconstruction resource enforcement", () => {
  it("reconstructs valid history within limits", () => {
    withStore(store => {
      const f = fixture();

      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      const runtime = new AuditRuntime(store);

      expect(
        runtime.reconstruct(
          f.appendTrust
        ).status
      ).toBe("VERIFIED");
    });
  });

  it("rejects oversized chain identifiers before retrieval", () => {
    withStore(store => {
      const f = fixture();

      const runtime = new AuditRuntime(
        store,
        limits({ maxChainIdBytes: 4 })
      );

      const read = vi.spyOn(
        store,
        "readCheckpoint"
      );

      expect(
        runtime.reconstruct(
          f.appendTrust
        ).status
      ).toBe("UNVERIFIED");

      expect(read).not.toHaveBeenCalled();
    });
  });

  it("rejects excessive checkpoint length before restoration", () => {
    withStore(store => {
      const f = fixture();

      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      expect(
        store.append(
          chainId,
          f.second,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBe(true);

      const runtime = new AuditRuntime(
        store,
        limits({ maxHistoryRecords: 1 })
      );

      const restore = vi.spyOn(
        store,
        "restore"
      );

      expect(
        runtime.reconstruct({
          ...f.trust,
          expectedHead: digest(f.second)
        }).status
      ).toBe("UNVERIFIED");

      expect(restore).not.toHaveBeenCalled();
    });
  });

  it("rejects oversized authenticated records", () => {
    withStore(store => {
      const f = fixture({
        text: "x".repeat(4096)
      });

      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      const runtime = new AuditRuntime(
        store,
        limits({
          maxRecordBytes: 1024,
          maxStringBytes: 1024
        })
      );

      expect(
        runtime.reconstruct(
          f.appendTrust
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects excessive nested snapshot depth", () => {
    withStore(store => {
      let value: unknown = 1;

      for (let index = 0; index < 12; index++) {
        value = { nested: value };
      }

      const f = fixture(value);

      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      const runtime = new AuditRuntime(
        store,
        limits({ maxDepth: 6 })
      );

      const result = runtime.reconstruct(
        f.appendTrust
      );

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
    });
  });
});

describe("writer resource enforcement before persistence", () => {
  it("commits bounded genesis and append records", () => {
    withStore(store => {
      const f = fixture();

      const writer =
        new AuditRuntimeWriter(store);

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("COMMITTED");

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("COMMITTED");
    });
  });

  it("rejects oversized genesis before storage initialization", () => {
    withStore(store => {
      const f = fixture({
        text: "x".repeat(4096)
      });

      const writer = new AuditRuntimeWriter(
        store,
        limits({
          maxRecordBytes: 1024,
          maxStringBytes: 1024
        })
      );

      const initialize = vi.spyOn(
        store,
        "initialize"
      );

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("REJECTED");

      expect(initialize).not.toHaveBeenCalled();

      expect(
        store.readCheckpoint(chainId)
      ).toBeNull();
    });
  });

  it("rejects proxies before canonical copying", () => {
    withStore(store => {
      const f = fixture();

      const ownKeys = vi.fn(() => []);

      const input = new Proxy(
        f.first,
        { ownKeys }
      );

      const writer =
        new AuditRuntimeWriter(store);

      expect(
        writer.initialize(
          input,
          f.genesisTrust
        ).status
      ).toBe("REJECTED");

      expect(ownKeys).not.toHaveBeenCalled();

      expect(
        store.readCheckpoint(chainId)
      ).toBeNull();
    });
  });

  it("rejects append at the historical record limit", () => {
    withStore(store => {
      const f = fixture();

      const writer = new AuditRuntimeWriter(
        store,
        limits({ maxHistoryRecords: 1 })
      );

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("COMMITTED");

      const append = vi.spyOn(
        store as unknown as { insertRecord: (...args: unknown[]) => void },
        "insertRecord"
      );

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(append).not.toHaveBeenCalled();

      expectGenesis(store, f);
    });
  });

  it("rejects projected historical byte overflow", () => {
    withStore(store => {
      const f = fixture();

      const firstBytes = Buffer.byteLength(
        canonicalize(f.first),
        "utf8"
      );

      const secondBytes = Buffer.byteLength(
        canonicalize(f.second),
        "utf8"
      );

      const writer = new AuditRuntimeWriter(
        store,
        limits({
          maxRecordBytes: Math.max(
            firstBytes,
            secondBytes
          ),
          maxStringBytes: Math.max(
            firstBytes,
            secondBytes
          ),
          maxHistoryBytes:
            firstBytes + secondBytes + 2
        })
      );

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("COMMITTED");

      const append = vi.spyOn(
        store as unknown as { insertRecord: (...args: unknown[]) => void },
        "insertRecord"
      );

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(append).not.toHaveBeenCalled();

      expectGenesis(store, f);
    });
  });

  it("rejects excessive nested snapshot depth before persistence", () => {
    withStore(store => {
      let value: unknown = 1;

      for (let index = 0; index < 12; index++) {
        value = { nested: value };
      }

      const f = fixture(value);

      const writer = new AuditRuntimeWriter(
        store,
        limits({ maxDepth: 6 })
      );

      const initialize = vi.spyOn(
        store,
        "initialize"
      );

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("REJECTED");

      expect(initialize).not.toHaveBeenCalled();
    });
  });
});

describe("direct SQLite resource enforcement", () => {
  it("rejects oversized records through direct storage access", () => {
    const f = fixture({
      text: "x".repeat(4096)
    });

    withStore(store => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(false);

      expect(
        store.readCheckpoint(chainId)
      ).toBeNull();
    }, limits({
      maxRecordBytes: 1024,
      maxStringBytes: 1024
    }));
  });

  it("enforces historical record count independently of writer", () => {
    const f = fixture();

    withStore(store => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      expect(
        store.append(
          chainId,
          f.second,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBe(false);

      expectGenesis(store, f);
    }, limits({
      maxHistoryRecords: 1
    }));
  });

  it("enforces aggregate history bytes independently of writer", () => {
    const f = fixture();

    const firstBytes = Buffer.byteLength(
      canonicalize(f.first),
      "utf8"
    );

    const secondBytes = Buffer.byteLength(
      canonicalize(f.second),
      "utf8"
    );

    withStore(store => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      expect(
        store.append(
          chainId,
          f.second,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBe(false);

      expectGenesis(store, f);
    }, limits({
      maxRecordBytes: Math.max(
        firstBytes,
        secondBytes
      ),
      maxStringBytes: Math.max(
        firstBytes,
        secondBytes
      ),
      maxHistoryBytes:
        firstBytes + secondBytes + 2
    }));
  });

  it("rejects oversized stored rows during restoration", () => {
    const f = fixture();

    withDatabase((store, db) => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      db.prepare(`
        UPDATE audit_history
        SET record = ?
        WHERE chain_id = ?
          AND sequence = 0
      `).run(
        "x".repeat(16384),
        chainId
      );

      expect(
        store.restore(
          chainId,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBeNull();
    }, limits({
      maxRecordBytes: 8192,
      maxStringBytes: 8192
    }));
  });

  it("rejects excessive stored checkpoint length", () => {
    const f = fixture();

    withDatabase((store, db) => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      db.prepare(`
        UPDATE history_checkpoints
        SET length = ?
        WHERE chain_id = ?
      `).run(1001, chainId);

      expect(
        store.restore(
          chainId,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBeNull();
    });
  });

  it("rejects excess stored rows despite a bounded checkpoint", () => {
    const f = fixture();

    withDatabase((store, db) => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      db.prepare(`
        INSERT INTO audit_history (
          chain_id,
          sequence,
          record,
          record_digest
        )
        VALUES (?, ?, ?, ?)
      `).run(
        chainId,
        1,
        canonicalize(f.second),
        digest(f.second)
      );

      expect(
        store.restore(
          chainId,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBeNull();
    }, limits({
      maxHistoryRecords: 1
    }));
  });

  it("rejects oversized checkpoint heads", () => {
    const f = fixture();

    withDatabase((store, db) => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      db.prepare(`
        UPDATE history_checkpoints
        SET head = ?
        WHERE chain_id = ?
      `).run(
        "x".repeat(16384),
        chainId
      );

      expect(
        store.restore(
          chainId,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBeNull();
    });
  });

  it("rolls back resource violations introduced during insertion", () => {
    const f = fixture();

    withDatabase((store, db) => {
      expect(
        store.initialize(
          f.first,
          f.storageTrust
        )
      ).toBe(true);

      db.exec(`
        CREATE TRIGGER oversized_append
        AFTER INSERT ON audit_history
        WHEN NEW.sequence > 0
        BEGIN
          UPDATE audit_history
          SET record = hex(zeroblob(16384))
          WHERE chain_id = NEW.chain_id
            AND sequence = NEW.sequence;
        END;
      `);

      expect(
        store.append(
          chainId,
          f.second,
          lineage.publicKey,
          digest(f.first)
        )
      ).toBe(false);

      expectGenesis(store, f);

      const row = db.prepare(`
        SELECT COUNT(*) AS total
        FROM audit_history
        WHERE chain_id = ?
      `).get(chainId);

      expect(Number(row?.total)).toBe(1);
    }, limits({
      maxRecordBytes: 8192,
      maxStringBytes: 8192
    }));
  });
});
