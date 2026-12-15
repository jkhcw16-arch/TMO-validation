import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";

import { AuditAnchorStore } from "../../src/validation/audit-anchor-store";
import { SqliteCheckpointStore } from "../../src/validation/sqlite-checkpoint";
import { initializeGenesis } from "../../src/validation/audit-genesis";
import { verifyAnchoredCheckpoint } from "../../src/validation/audit-trust-anchor";
import { advanceCheckpoint } from "../../src/validation/audit-checkpoint";
import { appendAudit } from "../../src/validation/audit-lineage";
import { digest } from "../../src/validation/canonical";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "anchor-test";

const genesis = appendAudit(
  chainId, 0, null, { event: "GENESIS" }, privateKey
);

const second = appendAudit(
  chainId, 1, genesis, { event: "SECOND" }, privateKey
);

const firstHead = digest(genesis);
const secondHead = digest(second);

const trust = {
  chainId,
  expectedHead: firstHead,
  publicKey
};

describe("persistent audit anchor", () => {
  it("persists an authorized genesis across restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "anchor-"));
    const path = join(dir, "anchor.db");

    try {
      const backend = new SqliteCheckpointStore(path);

      try {
        const anchor = new AuditAnchorStore(backend);

        expect(
          await initializeGenesis(genesis, trust, anchor)
        ).toBe(true);
      } finally {
        backend.close();
      }

      const reopened = new SqliteCheckpointStore(path);

      try {
        const anchor = new AuditAnchorStore(reopened);

        expect(await anchor.read(chainId)).toEqual({
          length: 1,
          head: firstHead
        });

        expect(
          await initializeGenesis(genesis, trust, anchor)
        ).toBe(false);
      } finally {
        reopened.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects invalid initialization and rollback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "anchor-"));
    const backend = new SqliteCheckpointStore(
      join(dir, "anchor.db")
    );

    try {
      const anchor = new AuditAnchorStore(backend);

      expect(
        await anchor.compareAndSet(chainId, null, {
          length: 2,
          head: secondHead
        })
      ).toBe(false);

      expect(
        await initializeGenesis(genesis, trust, anchor)
      ).toBe(true);

      expect(
        await advanceCheckpoint(
          [genesis, second],
          chainId,
          publicKey,
          secondHead,
          anchor
        )
      ).toBe(true);

      expect(
        await anchor.compareAndSet(
          chainId,
          { length: 2, head: secondHead },
          { length: 1, head: firstHead }
        )
      ).toBe(false);
    } finally {
      backend.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects restoration of an older local database", async () => {
    const dir = mkdtempSync(join(tmpdir(), "anchor-"));

    const localPath = join(dir, "local.db");
    const anchorPath = join(dir, "anchor.db");
    const backupPath = join(dir, "backup.db");

    try {
      const initial = new SqliteCheckpointStore(localPath);

      try {
        expect(
          await initializeGenesis(genesis, trust, initial)
        ).toBe(true);
      } finally {
        initial.close();
      }

      copyFileSync(localPath, backupPath);

      const local = new SqliteCheckpointStore(localPath);
      const backend = new SqliteCheckpointStore(anchorPath);

      try {
        const anchor = new AuditAnchorStore(backend);

        expect(
          await initializeGenesis(genesis, trust, anchor)
        ).toBe(true);

        expect(
          await advanceCheckpoint(
            [genesis, second],
            chainId,
            publicKey,
            secondHead,
            anchor
          )
        ).toBe(true);

        expect(
          await advanceCheckpoint(
            [genesis, second],
            chainId,
            publicKey,
            secondHead,
            local
          )
        ).toBe(true);

        expect(
          await verifyAnchoredCheckpoint(
            [genesis, second],
            chainId,
            publicKey,
            local,
            anchor
          )
        ).toBe(true);
      } finally {
        local.close();
        backend.close();
      }

      copyFileSync(backupPath, localPath);

      const restored = new SqliteCheckpointStore(localPath);
      const retained = new SqliteCheckpointStore(anchorPath);

      try {
        const anchor = new AuditAnchorStore(retained);

        expect(
          await verifyAnchoredCheckpoint(
            [genesis],
            chainId,
            publicKey,
            restored,
            anchor
          )
        ).toBe(false);

        expect(
          await verifyAnchoredCheckpoint(
            [genesis, second],
            chainId,
            publicKey,
            restored,
            anchor
          )
        ).toBe(false);
      } finally {
        restored.close();
        retained.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
