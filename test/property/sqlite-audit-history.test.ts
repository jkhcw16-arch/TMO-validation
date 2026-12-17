
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  SqliteAuditHistory
} from "../../src/validation/sqlite-audit-history";

import {
  appendAudit,
  verifyLineage
} from "../../src/validation/audit-lineage";

import {
  signSnapshot,
  restoreSignedSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  digest
} from "../../src/validation/canonical";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-durable-history";

function createHistory() {
  const first = appendAudit(
    chainId,
    0,
    null,
    signSnapshot(
      { event: 0, value: 10 },
      privateKey
    ),
    privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    signSnapshot(
      { event: 1, value: 20 },
      privateKey
    ),
    privateKey
  );

  const third = appendAudit(
    chainId,
    2,
    second,
    signSnapshot(
      { event: 2, value: 30 },
      privateKey
    ),
    privateKey
  );

  return {
    first,
    second,
    third,
    records: [first, second, third],
    trust: {
      chainId,
      expectedHead: digest(first),
      publicKey
    }
  };
}

function withStore(
  run: (store: SqliteAuditHistory) => void
): void {
  const store = new SqliteAuditHistory(":memory:");

  try {
    run(store);
  } finally {
    store.close();
  }
}

describe("durable signed audit history", () => {
  it("starts without a checkpoint", () => {
    withStore(store => {
      expect(
        store.readCheckpoint(chainId)
      ).toBeNull();
    });
  });

  it("initializes trusted genesis", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(true);

      expect(store.readCheckpoint(chainId)).toEqual({
        length: 1,
        head: digest(h.first)
      });
    });
  });

  it("rejects repeated genesis initialization", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(true);

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(false);
    });
  });

  it("rejects incorrect genesis digest", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.initialize(h.first, {
          ...h.trust,
          expectedHead: "0".repeat(64)
        })
      ).toBe(false);

      expect(
        store.readCheckpoint(chainId)
      ).toBeNull();
    });
  });

  it("rejects unauthorized genesis keys", () => {
    withStore(store => {
      const h = createHistory();

      const unauthorized =
        generateKeyPairSync("ed25519");

      expect(
        store.initialize(h.first, {
          ...h.trust,
          publicKey: unauthorized.publicKey
        })
      ).toBe(false);
    });
  });

  it("appends sequential signed records", () => {
    withStore(store => {
      const h = createHistory();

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

      expect(
        store.append(
          chainId,
          h.third,
          publicKey,
          digest(h.second)
        )
      ).toBe(true);

      expect(store.readCheckpoint(chainId)).toEqual({
        length: 3,
        head: digest(h.third)
      });
    });
  });

  it("rejects append without trusted genesis", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.append(
          chainId,
          h.second,
          publicKey,
          digest(h.first)
        )
      ).toBe(false);
    });
  });

  it("rejects skipped sequence positions", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(true);

      expect(
        store.append(
          chainId,
          h.third,
          publicKey,
          digest(h.first)
        )
      ).toBe(false);

      expect(store.readCheckpoint(chainId)).toEqual({
        length: 1,
        head: digest(h.first)
      });
    });
  });

  it("rejects stale expected heads", () => {
    withStore(store => {
      const h = createHistory();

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

      expect(
        store.append(
          chainId,
          h.third,
          publicKey,
          digest(h.first)
        )
      ).toBe(false);
    });
  });

  it("rejects duplicate signed records", () => {
    withStore(store => {
      const h = createHistory();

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

      expect(
        store.append(
          chainId,
          h.second,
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

  it("restores authenticated historical records", () => {
    withStore(store => {
      const h = createHistory();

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

      const restored = store.restore(
        chainId,
        publicKey,
        digest(h.second)
      );

      expect(restored).toEqual([
        h.first,
        h.second
      ]);

      expect(Object.isFrozen(restored)).toBe(true);

      expect(
        restored?.every(record =>
          Object.isFrozen(record)
        )
      ).toBe(true);

      expect(
        verifyLineage(
          restored ?? [],
          chainId,
          publicKey,
          digest(h.second)
        )
      ).toBe(true);
    });
  });

  it("reconstructs authenticated nested snapshots", () => {
    withStore(store => {
      const h = createHistory();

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

      const restored = store.restore(
        chainId,
        publicKey,
        digest(h.second)
      );

      expect(restored).not.toBeNull();

      const snapshots = restored!.map(record =>
        restoreSignedSnapshot(
          JSON.parse(record.payload).data,
          publicKey
        )
      );

      expect(
        snapshots.every(verifyFrozenSnapshot)
      ).toBe(true);

      expect(
        snapshots.map(item => item?.value)
      ).toEqual([
        { event: 0, value: 10 },
        { event: 1, value: 20 }
      ]);
    });
  });

  it("rejects restoration against incorrect trusted head", () => {
    withStore(store => {
      const h = createHistory();

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(true);

      expect(
        store.restore(
          chainId,
          publicKey,
          "0".repeat(64)
        )
      ).toBeNull();
    });
  });

  it("rejects unauthorized historical retrieval", () => {
    withStore(store => {
      const h = createHistory();

      const unauthorized =
        generateKeyPairSync("ed25519");

      expect(
        store.initialize(h.first, h.trust)
      ).toBe(true);

      expect(
        store.restore(
          chainId,
          unauthorized.publicKey,
          digest(h.first)
        )
      ).toBeNull();
    });
  });

  it("persists complete history across database reopen", () => {
    const directory = mkdtempSync(
      join(tmpdir(), "tmo-history-")
    );

    const path = join(directory, "history.db");
    const h = createHistory();

    try {
      const initial = new SqliteAuditHistory(path);

      try {
        expect(
          initial.initialize(h.first, h.trust)
        ).toBe(true);

        expect(
          initial.append(
            chainId,
            h.second,
            publicKey,
            digest(h.first)
          )
        ).toBe(true);
      } finally {
        initial.close();
      }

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
          reopened.append(
            chainId,
            h.third,
            publicKey,
            digest(h.second)
          )
        ).toBe(true);

        expect(
          reopened.restore(
            chainId,
            publicKey,
            digest(h.third)
          )
        ).toEqual(h.records);

        expect(
          reopened.readCheckpoint(chainId)
        ).toEqual({
          length: 3,
          head: digest(h.third)
        });
      } finally {
        reopened.close();
      }
    } finally {
      rmSync(directory, {
        recursive: true,
        force: true
      });
    }
  });
});
