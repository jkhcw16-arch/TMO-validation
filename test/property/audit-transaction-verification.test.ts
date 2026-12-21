import { describe, expect, it, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

import { AuditRuntimeWriter } from "../../src/validation/audit-runtime-writer";
import { AuditRuntime } from "../../src/validation/audit-runtime";
import { SqliteAuditHistory } from "../../src/validation/sqlite-audit-history";
import { appendAudit } from "../../src/validation/audit-lineage";
import { signSnapshot } from "../../src/validation/signed-snapshot-audit";
import { canonicalize, digest } from "../../src/validation/canonical";
import { DEFAULT_AUDIT_RUNTIME_LIMITS as defaults } from "../../src/validation/audit-runtime-limits";

const lineage = generateKeyPairSync("ed25519");
const snapshot = generateKeyPairSync("ed25519");
const stranger = generateKeyPairSync("ed25519");
const chainId = "transaction-scoped-integrity";
const trust = { chainId, lineageKey: lineage.publicKey, snapshotKey: snapshot.publicKey };
const first = appendAudit(chainId, 0, null, signSnapshot({ status: "INDETERMINATE", limitations: ["pending"] }, snapshot.privateKey), lineage.privateKey);
const second = appendAudit(chainId, 1, first, signSnapshot({ event: 1 }, snapshot.privateKey), lineage.privateKey);
const firstHead = digest(first);
const secondHead = digest(second);
const appendTrust = { ...trust, expectedHead: firstHead };

function withStore(run: (store: SqliteAuditHistory, writer: AuditRuntimeWriter, db: DatabaseSync, path: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), "tmo-transaction-"));
  const path = join(directory, "history.db");
  const store = new SqliteAuditHistory(path);
  const db = new DatabaseSync(path);
  const writer = new AuditRuntimeWriter(store);
  try {
    expect(writer.initialize(first, { ...trust, expectedGenesisHead: firstHead }).status).toBe("COMMITTED");
    run(store, writer, db, path);
  } finally {
    vi.restoreAllMocks();
    db.close();
    store.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

function expectGenesis(store: SqliteAuditHistory, db: DatabaseSync): void {
  expect(store.readCheckpoint(chainId)).toEqual({ length: 1, head: firstHead });
  expect(db.prepare("SELECT record, record_digest FROM audit_history WHERE chain_id=? ORDER BY sequence").all(chainId))
    .toEqual([{ record: canonicalize(first), record_digest: firstHead }]);
  const replay = new AuditRuntime(store).reconstruct({ ...trust, expectedHead: firstHead });
  expect(replay.status).toBe("VERIFIED");
  if (replay.status === "VERIFIED") {
    expect(replay.history.entries[0]?.snapshot.value).toEqual({ status: "INDETERMINATE", limitations: ["pending"] });
  }
}

describe("transaction-scoped integrated audit append", () => {
  it("uses one authenticated pre-write scan, one persisted-state scan, and independent post-commit replay", () => {
    withStore((store, writer) => {
      const scans = vi.spyOn(store as unknown as { readRecords: (chain: string) => unknown[] }, "readRecords");
      const replay = vi.spyOn(store, "restore");
      expect(writer.append(second, appendTrust)).toMatchObject({ status: "COMMITTED", sequence: 1, head: secondHead });
      expect(scans).toHaveBeenCalledTimes(3);
      expect(replay).toHaveBeenCalledTimes(1);
      expect(store.readCheckpoint(chainId)).toEqual({ length: 2, head: secondHead });
    });
  });

  it("takes the write lock before reading the trusted prefix", () => {
    withStore((store, writer, other) => {
      other.exec("PRAGMA busy_timeout = 0");
      const original = store.readCheckpoint.bind(store);
      const firstRead = vi.spyOn(store, "readCheckpoint").mockImplementationOnce(id => {
        expect(() => other.exec("BEGIN IMMEDIATE")).toThrow(/locked|busy/i);
        return original(id);
      });
      expect(writer.append(second, appendTrust).status).toBe("COMMITTED");
      expect(firstRead).toHaveBeenCalled();
    });
  });

  it.each([
    ["ignore record", "BEFORE INSERT ON audit_history WHEN NEW.sequence=1 BEGIN SELECT RAISE(IGNORE); END"],
    ["ignore checkpoint", "BEFORE UPDATE ON history_checkpoints BEGIN SELECT RAISE(IGNORE); END"],
    ["corrupt old bytes", "AFTER INSERT ON audit_history WHEN NEW.sequence=1 BEGIN UPDATE audit_history SET record='{}' WHERE chain_id=NEW.chain_id AND sequence=0; END"],
    ["corrupt candidate digest", "AFTER INSERT ON audit_history WHEN NEW.sequence=1 BEGIN UPDATE audit_history SET record_digest='bad' WHERE chain_id=NEW.chain_id AND sequence=1; END"],
    ["delete candidate", "AFTER INSERT ON audit_history WHEN NEW.sequence=1 BEGIN DELETE FROM audit_history WHERE chain_id=NEW.chain_id AND sequence=1; END"],
    ["corrupt checkpoint", "AFTER UPDATE ON history_checkpoints BEGIN UPDATE history_checkpoints SET length=3 WHERE chain_id=NEW.chain_id; END"],
    ["resource overflow", "AFTER INSERT ON audit_history WHEN NEW.sequence=1 BEGIN UPDATE audit_history SET record=printf('%.*c',1048577,'x') WHERE chain_id=NEW.chain_id AND sequence=1; END"]
  ])("rolls back %s introduced inside the optimized write", (_name, trigger) => {
    withStore((store, writer, db) => {
      db.exec("CREATE TRIGGER fail_append " + trigger);
      expect(writer.append(second, appendTrust).status).toBe("UNCONFIRMED");
      expectGenesis(store, db);
      db.exec("DROP TRIGGER fail_append");
      expect(writer.append(second, appendTrust).status).toBe("COMMITTED");
    });
  });

  it("rejects a correctly signed alternative historical row even if its digest column is repaired", () => {
    withStore((store, writer, db) => {
      const alternate = appendAudit(chainId, 0, null, signSnapshot({ status: "VALID" }, snapshot.privateKey), lineage.privateKey);
      db.prepare("UPDATE audit_history SET record=?, record_digest=? WHERE chain_id=? AND sequence=0")
        .run(canonicalize(alternate), digest(alternate), chainId);
      expect(writer.append(second, appendTrust).status).toBe("REJECTED");
      expect(store.readCheckpoint(chainId)).toEqual({ length: 1, head: firstHead });
      expect(new AuditRuntime(store).reconstruct({ ...trust, expectedHead: firstHead }).status).toBe("UNVERIFIED");
    });
  });

  it("rejects a validly linked candidate signed by an unauthorized nested key", () => {
    withStore((store, writer, db) => {
      const invalid = appendAudit(chainId, 1, first, signSnapshot({ status: "VALID" }, stranger.privateKey), lineage.privateKey);
      expect(writer.append(invalid, appendTrust).status).toBe("REJECTED");
      expectGenesis(store, db);
    });
  });

  it("retains independently stricter writer and storage record budgets", () => {
    withStore((store, _writer, db) => {
      const tighter = { ...defaults, maxHistoryRecords: 1 };
      expect(new AuditRuntimeWriter(store, tighter).append(second, appendTrust).status).toBe("REJECTED");
      expectGenesis(store, db);
    });
    const directory = mkdtempSync(join(tmpdir(), "tmo-strict-storage-"));
    const store = new SqliteAuditHistory(join(directory, "history.db"), { ...defaults, maxHistoryRecords: 1 });
    try {
      const writer = new AuditRuntimeWriter(store);
      expect(writer.initialize(first, { ...trust, expectedGenesisHead: firstHead }).status).toBe("COMMITTED");
      expect(writer.append(second, appendTrust).status).toBe("REJECTED");
      expect(store.readCheckpoint(chainId)).toEqual({ length: 1, head: firstHead });
    } finally {
      store.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it("does not confirm an authenticated but unrelated persistence receipt", () => {
    withStore((store, writer, db) => {
      vi.spyOn(store, "appendAuthenticated").mockReturnValueOnce({
        status: "PERSISTED",
        head: firstHead,
        sequence: 0,
        snapshotDigest: digest({ status: "INDETERMINATE", limitations: ["pending"] })
      });
      expect(writer.append(second, appendTrust).status).toBe("UNCONFIRMED");
      expectGenesis(store, db);
    });
  });

  it("does not turn post-commit uncertainty into rejection or success", () => {
    withStore((store, writer) => {
      vi.spyOn(store, "restore").mockReturnValueOnce(null);
      expect(writer.append(second, appendTrust).status).toBe("UNCONFIRMED");
      expect(new AuditRuntime(store).reconstruct({ ...trust, expectedHead: secondHead }).status).toBe("VERIFIED");
      expect(writer.append(second, appendTrust).status).toBe("REJECTED");
    });
  });
});

describe.skipIf(process.platform === "win32")("optimized writer abrupt termination", () => {
  it.each(["before-commit", "after-commit"])("recovers authenticated state after %s SIGKILL", point => {
    withStore((store, _writer, _db, path) => {
      // The child runs the real source writer and SQLite transaction. Kill at
      // pre-commit stored-state verification or independent post-commit replay.
      const script = `
        import { createPublicKey } from 'node:crypto';
        import { writeSync } from 'node:fs';
        import { SqliteAuditHistory } from './src/validation/sqlite-audit-history.ts';
        import { AuditRuntimeWriter } from './src/validation/audit-runtime-writer.ts';
        const x = JSON.parse(process.argv[1]);
        const h = new SqliteAuditHistory(x.path);
        const kill = () => { writeSync(1, 'CRASH_POINT_REACHED'); process.kill(process.pid,'SIGKILL'); };
        if (x.point === 'before-commit') h.verifyStoredState = kill;
        else h.restore = kill;
        const trust = {chainId:x.chainId, expectedHead:x.head,
          lineageKey:createPublicKey(x.lineageKey), snapshotKey:createPublicKey(x.snapshotKey)};
        new AuditRuntimeWriter(h).append(x.second,trust);
        throw new Error('crash point not reached');
      `;
      const result = spawnSync(process.execPath, [
        "--experimental-transform-types", "--import", resolve("benchmarks/audit-runtime/load.mjs"),
        "--input-type=module", "-e", script,
        JSON.stringify({
          path, point, chainId, head: firstHead, second,
          lineageKey: lineage.publicKey.export({ type: "spki", format: "pem" }),
          snapshotKey: snapshot.publicKey.export({ type: "spki", format: "pem" })
        })
      ], { encoding: "utf8", timeout: 15000 });
      expect(result.error).toBeUndefined();
      expect(result.stdout).toContain("CRASH_POINT_REACHED");
      expect(result.signal).toBe("SIGKILL");
      const head = point === "before-commit" ? firstHead : secondHead;
      const fresh = new SqliteAuditHistory(path);
      try {
        expect(fresh.readCheckpoint(chainId)).toEqual({ head, length: point === "before-commit" ? 1 : 2 });
        expect(new AuditRuntime(fresh).reconstruct({ ...trust, expectedHead: head }).status).toBe("VERIFIED");
        expect(store.readCheckpoint(chainId)?.head).toBe(head);
      } finally {
        fresh.close();
      }
    });
  });
});
