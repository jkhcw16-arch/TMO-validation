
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
  appendAudit,
  verifyLineage
} from "../../src/validation/audit-lineage";

import {
  advanceCheckpoint
} from "../../src/validation/audit-checkpoint";

import {
  SqliteCheckpointStore
} from "../../src/validation/sqlite-checkpoint";

import {
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-snapshot-history";

function createHistory() {
  const firstSnapshot = signSnapshot(
    {
      event: 0,
      measurement: 10,
      status: "INDETERMINATE"
    },
    privateKey
  );

  const first = appendAudit(
    chainId,
    0,
    null,
    firstSnapshot,
    privateKey
  );

  const secondSnapshot = signSnapshot(
    {
      event: 1,
      measurement: 20,
      status: "INDETERMINATE"
    },
    privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    secondSnapshot,
    privateKey
  );

  return {
    first,
    second,
    records: [first, second],
    head: digest(second)
  };
}

describe("signed snapshot checkpoint integration", () => {
  it("verifies authenticated snapshot lineage", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        history.records,
        chainId,
        publicKey,
        history.head
      )
    ).toBe(true);
  });

  it("reconstructs historical snapshots", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        history.records,
        chainId,
        publicKey,
        history.head
      )
    ).toBe(true);

    const restored = history.records.map(record => {
      const payload = JSON.parse(record.payload);

      return restoreSignedSnapshot(
        payload.data,
        publicKey
      );
    });

    expect(restored[0]?.value).toEqual({
      event: 0,
      measurement: 10,
      status: "INDETERMINATE"
    });

    expect(restored[1]?.value).toEqual({
      event: 1,
      measurement: 20,
      status: "INDETERMINATE"
    });

    expect(restored.every(verifyFrozenSnapshot))
      .toBe(true);
  });

  it("preserves lineage through serialization", () => {
    const history = createHistory();

    const transported = JSON.parse(
      JSON.stringify(history.records)
    );

    expect(
      verifyLineage(
        transported,
        chainId,
        publicKey,
        history.head
      )
    ).toBe(true);
  });

  it("rejects truncated history", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        [history.first],
        chainId,
        publicKey,
        history.head
      )
    ).toBe(false);
  });

  it("rejects reordered history", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        [history.second, history.first],
        chainId,
        publicKey,
        history.head
      )
    ).toBe(false);
  });

  it("rejects duplicate history records", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        [history.first, history.second, history.second],
        chainId,
        publicKey,
        history.head
      )
    ).toBe(false);
  });

  it("rejects an incorrect chain identity", () => {
    const history = createHistory();

    expect(
      verifyLineage(
        history.records,
        "incorrect-chain",
        publicKey,
        history.head
      )
    ).toBe(false);
  });

  it("rejects an unauthorized verification key", () => {
    const history = createHistory();

    const unauthorized =
      generateKeyPairSync("ed25519");

    expect(
      verifyLineage(
        history.records,
        chainId,
        unauthorized.publicKey,
        history.head
      )
    ).toBe(false);
  });

  it("persists and advances checkpoints after reopening", async () => {
    const directory = mkdtempSync(
      join(tmpdir(), "tmo-snapshot-")
    );

    const path = join(directory, "checkpoint.db");
    const history = createHistory();

    try {
      const initial = new SqliteCheckpointStore(path);

      try {
        expect(
          await advanceCheckpoint(
            [history.first],
            chainId,
            publicKey,
            digest(history.first),
            initial
          )
        ).toBe(true);
      } finally {
        initial.close();
      }

      const reopened = new SqliteCheckpointStore(path);

      try {
        expect(await reopened.read(chainId)).toEqual({
          length: 1,
          head: digest(history.first)
        });

        expect(
          await advanceCheckpoint(
            history.records,
            chainId,
            publicKey,
            history.head,
            reopened
          )
        ).toBe(true);

        expect(await reopened.read(chainId)).toEqual({
          length: 2,
          head: history.head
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

  it("rejects checkpoint replay and rollback", async () => {
    const directory = mkdtempSync(
      join(tmpdir(), "tmo-replay-")
    );

    const store = new SqliteCheckpointStore(
      join(directory, "checkpoint.db")
    );

    const history = createHistory();

    try {
      expect(
        await advanceCheckpoint(
          history.records,
          chainId,
          publicKey,
          history.head,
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
      ).toBe(false);

      expect(
        await advanceCheckpoint(
          [history.first],
          chainId,
          publicKey,
          digest(history.first),
          store
        )
      ).toBe(false);

      expect(await store.read(chainId)).toEqual({
        length: 2,
        head: history.head
      });
    } finally {
      store.close();

      rmSync(directory, {
        recursive: true,
        force: true
      });
    }
  });
});
