
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { digest } from "../../src/validation/canonical";

import {
  signSnapshot,
  restoreSignedSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  appendAudit
} from "../../src/validation/audit-lineage";

import {
  initializeGenesis
} from "../../src/validation/audit-genesis";

import {
  advanceCheckpoint
} from "../../src/validation/audit-checkpoint";

import {
  AuditAnchorStore
} from "../../src/validation/audit-anchor-store";

import {
  verifyAnchoredCheckpoint
} from "../../src/validation/audit-trust-anchor";

import {
  SqliteCheckpointStore
} from "../../src/validation/sqlite-checkpoint";

import {
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-anchored-history";

function createHistory() {
  const first = appendAudit(
    chainId,
    0,
    null,
    signSnapshot(
      {
        event: 0,
        measurement: 10,
        status: "INDETERMINATE"
      },
      privateKey
    ),
    privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    signSnapshot(
      {
        event: 1,
        measurement: 20,
        status: "INDETERMINATE"
      },
      privateKey
    ),
    privateKey
  );

  return {
    first,
    second,
    records: [first, second],
    head: digest(second),
    trust: {
      chainId,
      expectedHead: digest(first),
      publicKey
    }
  };
}

async function withStores(
  run: (
    local: SqliteCheckpointStore,
    anchor: AuditAnchorStore
  ) => Promise<void>
): Promise<void> {
  const directory = mkdtempSync(
    join(tmpdir(), "tmo-anchor-")
  );

  const local = new SqliteCheckpointStore(
    join(directory, "local.db")
  );

  const backend = new SqliteCheckpointStore(
    join(directory, "anchor.db")
  );

  const anchor = new AuditAnchorStore(backend);

  try {
    await run(local, anchor);
  } finally {
    local.close();
    backend.close();

    rmSync(directory, {
      recursive: true,
      force: true
    });
  }
}

describe("signed snapshot trusted anchoring", () => {
  it("initializes trusted snapshot genesis", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          local
        )
      ).toBe(true);

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          anchor
        )
      ).toBe(true);

      expect(
        await verifyAnchoredCheckpoint(
          [history.first],
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(true);
    });
  });

  it("rejects incorrect genesis identity", async () => {
    await withStores(async (local) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          {
            ...history.trust,
            chainId: "incorrect-chain"
          },
          local
        )
      ).toBe(false);

      expect(await local.read(chainId)).toBeNull();
    });
  });

  it("rejects an incorrect trusted genesis digest", async () => {
    await withStores(async (local) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          {
            ...history.trust,
            expectedHead: "0".repeat(64)
          },
          local
        )
      ).toBe(false);
    });
  });

  it("rejects repeated genesis initialization", async () => {
    await withStores(async (local) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          local
        )
      ).toBe(true);

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          local
        )
      ).toBe(false);
    });
  });

  it("rejects verification without an anchor", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          local
        )
      ).toBe(true);

      expect(
        await verifyAnchoredCheckpoint(
          [history.first],
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(false);
    });
  });

  it("detects divergence between local and anchor", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          local
        )
      ).toBe(true);

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          anchor
        )
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          history.records,
          chainId,
          publicKey,
          history.head,
          anchor
        )
      ).toBe(true);

      expect(
        await verifyAnchoredCheckpoint(
          [history.first],
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(false);
    });
  });

  it("reconstructs synchronized anchored snapshots", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      for (const store of [local, anchor]) {
        expect(
          await initializeGenesis(
            history.first,
            history.trust,
            store
          )
        ).toBe(true);

        expect(
          await advanceCheckpoint(
            history.records,
            chainId,
            publicKey,
            history.head,
            store
          )
        ).toBe(true);
      }

      expect(
        await verifyAnchoredCheckpoint(
          history.records,
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(true);

      const restored = history.records.map(record =>
        restoreSignedSnapshot(
          JSON.parse(record.payload).data,
          publicKey
        )
      );

      expect(restored.every(verifyFrozenSnapshot))
        .toBe(true);

      expect(restored[1]?.value).toEqual({
        event: 1,
        measurement: 20,
        status: "INDETERMINATE"
      });
    });
  });

  it("rejects historical truncation against anchor", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      for (const store of [local, anchor]) {
        expect(
          await initializeGenesis(
            history.first,
            history.trust,
            store
          )
        ).toBe(true);

        expect(
          await advanceCheckpoint(
            history.records,
            chainId,
            publicKey,
            history.head,
            store
          )
        ).toBe(true);
      }

      expect(
        await verifyAnchoredCheckpoint(
          [history.first],
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(false);
    });
  });

  it("rejects anchor rollback", async () => {
    await withStores(async (local, anchor) => {
      const history = createHistory();

      expect(
        await initializeGenesis(
          history.first,
          history.trust,
          anchor
        )
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          history.records,
          chainId,
          publicKey,
          history.head,
          anchor
        )
      ).toBe(true);

      expect(
        await anchor.compareAndSet(
          chainId,
          {
            length: 2,
            head: history.head
          },
          {
            length: 1,
            head: digest(history.first)
          }
        )
      ).toBe(false);

      expect(await anchor.read(chainId)).toEqual({
        length: 2,
        head: history.head
      });
    });
  });

  it("rejects an unauthorized genesis key", async () => {
    await withStores(async (local) => {
      const history = createHistory();

      const unauthorized =
        generateKeyPairSync("ed25519");

      expect(
        await initializeGenesis(
          history.first,
          {
            ...history.trust,
            publicKey: unauthorized.publicKey
          },
          local
        )
      ).toBe(false);
    });
  });
});
