
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import { digest } from "../../src/validation/canonical";

import {
  signSnapshot,
  restoreSignedSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  appendAudit,
  verifyLineage
} from "../../src/validation/audit-lineage";

import {
  advanceCheckpoint
} from "../../src/validation/audit-checkpoint";

import {
  initializeGenesis
} from "../../src/validation/audit-genesis";

import {
  SqliteCheckpointStore
} from "../../src/validation/sqlite-checkpoint";

import {
  verifyAnchoredCheckpoint
} from "../../src/validation/audit-trust-anchor";

import {
  AuditAnchorStore
} from "../../src/validation/audit-anchor-store";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const unauthorized =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-adversarial";

function snapshot(value: number) {
  return signSnapshot(
    {
      measurement: value,
      status: "INDETERMINATE"
    },
    privateKey
  );
}

function history() {
  const first = appendAudit(
    chainId,
    0,
    null,
    snapshot(10),
    privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    snapshot(20),
    privateKey
  );

  const alternative = appendAudit(
    chainId,
    1,
    first,
    snapshot(99),
    privateKey
  );

  return {
    first,
    second,
    alternative,
    records: [first, second],
    head: digest(second),
    trust: {
      chainId,
      expectedHead: digest(first),
      publicKey
    }
  };
}

describe("adversarial snapshot checkpoints", () => {
  it("rejects a conflicting history against trusted head", () => {
    const h = history();

    expect(
      verifyLineage(
        [h.first, h.alternative],
        chainId,
        publicKey,
        h.head
      )
    ).toBe(false);
  });

  it("rejects a signed fork after checkpoint advancement", async () => {
    const h = history();
    const store = new SqliteCheckpointStore(":memory:");

    try {
      expect(
        await initializeGenesis(
          h.first,
          h.trust,
          store
        )
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          h.records,
          chainId,
          publicKey,
          h.head,
          store
        )
      ).toBe(true);

      const third = appendAudit(
        chainId,
        2,
        h.alternative,
        snapshot(100),
        privateKey
      );

      expect(
        await advanceCheckpoint(
          [h.first, h.alternative, third],
          chainId,
          publicKey,
          digest(third),
          store
        )
      ).toBe(false);

      expect(await store.read(chainId)).toEqual({
        length: 2,
        head: h.head
      });
    } finally {
      store.close();
    }
  });

  it("permits only one competing checkpoint update", async () => {
    const h = history();
    const store = new SqliteCheckpointStore(":memory:");

    try {
      expect(
        await initializeGenesis(
          h.first,
          h.trust,
          store
        )
      ).toBe(true);

      const results = await Promise.all([
        advanceCheckpoint(
          h.records,
          chainId,
          publicKey,
          h.head,
          store
        ),
        advanceCheckpoint(
          [h.first, h.alternative],
          chainId,
          publicKey,
          digest(h.alternative),
          store
        )
      ]);

      expect(results.filter(Boolean)).toHaveLength(1);

      const checkpoint = await store.read(chainId);

      expect(checkpoint?.length).toBe(2);

      expect([
        h.head,
        digest(h.alternative)
      ]).toContain(checkpoint?.head);
    } finally {
      store.close();
    }
  });

  it("rejects a modified lineage payload", () => {
    const h = history();

    const modified = {
      ...h.second,
      payload: "{}"
    };

    expect(
      verifyLineage(
        [h.first, modified],
        chainId,
        publicKey,
        digest(modified)
      )
    ).toBe(false);
  });

  it("rejects a record signed by an unauthorized key", () => {
    const h = history();

    const modified = appendAudit(
      chainId,
      1,
      h.first,
      snapshot(20),
      unauthorized.privateKey
    );

    expect(
      verifyLineage(
        [h.first, modified],
        chainId,
        publicKey,
        digest(modified)
      )
    ).toBe(false);
  });

  it("detects unauthorized nested snapshot signatures", () => {
    const h = history();

    const invalidSnapshot = signSnapshot(
      { measurement: 999 },
      unauthorized.privateKey
    );

    const record = appendAudit(
      chainId,
      1,
      h.first,
      invalidSnapshot,
      privateKey
    );

    // Outer lineage authenticity is not sufficient.
    expect(
      verifyLineage(
        [h.first, record],
        chainId,
        publicKey,
        digest(record)
      )
    ).toBe(true);

    expect(
      restoreSignedSnapshot(
        JSON.parse(record.payload).data,
        publicKey
      )
    ).toBeNull();
  });

  it("detects malformed nested snapshot content", () => {
    const h = history();

    const record = appendAudit(
      chainId,
      1,
      h.first,
      { invalid: true },
      privateKey
    );

    expect(
      verifyLineage(
        [h.first, record],
        chainId,
        publicKey,
        digest(record)
      )
    ).toBe(true);

    expect(
      restoreSignedSnapshot(
        JSON.parse(record.payload).data,
        publicKey
      )
    ).toBeNull();
  });

  it("rejects stale compare-and-set expectations", async () => {
    const h = history();
    const store = new SqliteCheckpointStore(":memory:");

    try {
      expect(
        await initializeGenesis(
          h.first,
          h.trust,
          store
        )
      ).toBe(true);

      const stale = await store.read(chainId);

      expect(
        await advanceCheckpoint(
          h.records,
          chainId,
          publicKey,
          h.head,
          store
        )
      ).toBe(true);

      expect(
        await store.compareAndSet(
          chainId,
          stale,
          {
            length: 3,
            head: "a".repeat(64)
          }
        )
      ).toBe(false);
    } finally {
      store.close();
    }
  });

  it("detects conflicting local and anchored heads", async () => {
    const h = history();

    const local = new SqliteCheckpointStore(":memory:");
    const backend = new SqliteCheckpointStore(":memory:");
    const anchor = new AuditAnchorStore(backend);

    try {
      for (const store of [local, anchor]) {
        expect(
          await initializeGenesis(
            h.first,
            h.trust,
            store
          )
        ).toBe(true);
      }

      expect(
        await advanceCheckpoint(
          h.records,
          chainId,
          publicKey,
          h.head,
          local
        )
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          [h.first, h.alternative],
          chainId,
          publicKey,
          digest(h.alternative),
          anchor
        )
      ).toBe(true);

      expect(
        await verifyAnchoredCheckpoint(
          h.records,
          chainId,
          publicKey,
          local,
          anchor
        )
      ).toBe(false);
    } finally {
      local.close();
      backend.close();
    }
  });

  it("rejects replay of an already committed checkpoint", async () => {
    const h = history();
    const store = new SqliteCheckpointStore(":memory:");

    try {
      expect(
        await initializeGenesis(
          h.first,
          h.trust,
          store
        )
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          h.records,
          chainId,
          publicKey,
          h.head,
          store
        )
      ).toBe(true);

      for (let i = 0; i < 5; i++) {
        expect(
          await advanceCheckpoint(
            h.records,
            chainId,
            publicKey,
            h.head,
            store
          )
        ).toBe(false);
      }

      expect(await store.read(chainId)).toEqual({
        length: 2,
        head: h.head
      });
    } finally {
      store.close();
    }
  });
});
