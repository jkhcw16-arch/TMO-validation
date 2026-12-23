import { describe, expect, it, vi } from "vitest";
import fc from "fast-check";
import { createHash, generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditRuntime } from "../../src/validation/audit-runtime";
import { AuditRuntimeWriter } from "../../src/validation/audit-runtime-writer";
import { SqliteAuditHistory } from "../../src/validation/sqlite-audit-history";
import { appendAudit } from "../../src/validation/audit-lineage";
import { signAudit, type SignedAudit } from "../../src/validation/signed-audit";
import { signSnapshot, restoreSignedSnapshot, SIGNED_SNAPSHOT_SCHEMA } from "../../src/validation/signed-snapshot-audit";
import { canonicalize, digest } from "../../src/validation/canonical";
import { verifyFrozenSnapshot } from "../../src/validation/immutable-snapshot";
import { reconstructAuditEntry } from "../../src/validation/audit-authenticated-entry";
import { DEFAULT_AUDIT_RUNTIME_LIMITS as defaults, type AuditRuntimeLimits } from "../../src/validation/audit-runtime-limits";
import * as publicApi from "../../src/index";

const lineage = generateKeyPairSync("ed25519");
const snapshot = generateKeyPairSync("ed25519");
const wrong = generateKeyPairSync("ed25519");
const chainId = "replay-invocation";
const trust = { chainId, lineageKey: lineage.publicKey, snapshotKey: snapshot.publicKey };
const first = appendAudit(chainId, 0, null, signSnapshot({ event: 0 }, snapshot.privateKey), lineage.privateKey);
const second = appendAudit(chainId, 1, first, signSnapshot({ event: 1 }, snapshot.privateKey), lineage.privateKey);
const withHead = (r: SignedAudit) => ({ ...trust, expectedHead: digest(r) });
const outer = (nested: unknown) => appendAudit(chainId, 0, null, nested, lineage.privateKey);
const config = (overrides: Partial<AuditRuntimeLimits>) => ({ ...defaults, ...overrides });

function withDb(run: (store: SqliteAuditHistory, db: DatabaseSync, path: string) => void, limits = defaults) {
  const dir = mkdtempSync(join(tmpdir(), "tmo-replay-pipeline-"));
  const path = join(dir, "history.db");
  const store = new SqliteAuditHistory(path, limits);
  const db = new DatabaseSync(path);
  try { run(store, db, path); }
  finally { vi.restoreAllMocks(); db.close(); store.close(); rmSync(dir, { recursive: true, force: true }); }
}

function seed(db: DatabaseSync, records: SignedAudit[]) {
  const statement = db.prepare("INSERT INTO audit_history VALUES (?,?,?,?)");
  for (const [i, record] of records.entries()) statement.run(chainId, i, canonicalize(record), digest(record));
  db.prepare("INSERT INTO history_checkpoints VALUES (?,?,?)").run(chainId, records.length, digest(records.at(-1)));
}

describe("invocation-scoped authenticated replay", () => {
  it("does not export the internal parsed-authentication helper", () => {
    expect(publicApi).not.toHaveProperty("authenticateAuditPayload");
  });

  it("preserves authenticated immutable snapshot semantics over generated JSON", () => {
    fc.assert(fc.property(fc.jsonValue(), value => {
      const signed = signSnapshot(value, snapshot.privateKey);
      const record = outer(signed);
      const existing = restoreSignedSnapshot(signed, snapshot.publicKey);
      const entry = reconstructAuditEntry(record, 0, trust, defaults);
      expect(existing).not.toBeNull();
      expect(entry?.snapshot).toEqual(existing);
      expect(entry?.recordDigest).toBe(digest(record));
      expect(verifyFrozenSnapshot(entry?.snapshot)).toBe(true);
      expect(Object.isFrozen(entry)).toBe(true);
    }), { numRuns: 100, seed: 20261222 });
  });

  it.each([
    null, true, -0, { "2": 1, "10": 2, a: ["\uD800", "é", "😀", "\u0000", "a\\b\u2028"] },
    JSON.parse('{"__proto__":{"polluted":false},"constructor":{"x":1},"nested":[{},[]]}')
  ])("retains canonical edge-case output %j", value => {
    const record = outer(signSnapshot(value, snapshot.privateKey));
    withDb((store, db) => {
      seed(db, [record]);
      const r = new AuditRuntime(store).reconstruct(withHead(record));
      expect(r.status).toBe("VERIFIED");
      if (r.status === "VERIFIED") {
        expect(r.history.entries[0]?.snapshot.digest).toBe(digest(value));
        expect(verifyFrozenSnapshot(r.history.entries[0]?.snapshot)).toBe(true);
        expect(canonicalize(r.history.entries[0]?.snapshot.value)).toBe(canonicalize(value));
      }
    });
  });

  it.each([
    ["wrong nested key", () => signSnapshot({ x: 1 }, wrong.privateKey)],
    ["wrong digest in valid nested signature", () => signAudit({ schema: SIGNED_SNAPSHOT_SCHEMA, snapshot: { value: 1, digest: "0".repeat(64) } }, snapshot.privateKey)],
    ["wrong schema", () => signAudit({ schema: "unknown", snapshot: { value: 1, digest: digest(1) } }, snapshot.privateKey)],
    ["extra snapshot field", () => signAudit({ schema: SIGNED_SNAPSHOT_SCHEMA, snapshot: { value: 1, digest: digest(1), extra: true } }, snapshot.privateKey)],
    ["noncanonical signature encoding", () => { const a = signSnapshot(1, snapshot.privateKey); return { ...a, signature: a.signature + "=" }; }],
  ] as const)("fails closed: %s", (_label, make) => {
    const record = outer(make());
    withDb((store, db) => {
      seed(db, [record]);
      const r = new AuditRuntime(store).reconstruct(withHead(record));
      expect(r.status).toBe("UNVERIFIED");
      expect(r).not.toHaveProperty("history");
    });
  });

  it("rechecks trust and stored bytes on every replay; never reuses prior success", () => {
    withDb((store, db) => {
      seed(db, [first, second]);
      const runtime = new AuditRuntime(store);
      expect(runtime.reconstruct(withHead(second)).status).toBe("VERIFIED");
      expect(runtime.reconstruct({ ...withHead(second), snapshotKey: wrong.publicKey }).status).toBe("UNVERIFIED");
      expect(runtime.reconstruct({ ...withHead(second), lineageKey: wrong.publicKey }).status).toBe("UNVERIFIED");
      db.prepare("UPDATE audit_history SET record_digest=? WHERE sequence=0").run("0".repeat(64));
      expect(runtime.reconstruct(withHead(second)).status).toBe("UNVERIFIED");
      db.prepare("UPDATE audit_history SET record_digest=? WHERE sequence=0").run(digest(first));
      expect(runtime.reconstruct(withHead(second)).status).toBe("VERIFIED");
      expect(runtime.reconstruct(withHead(first)).status).toBe("UNVERIFIED");
    });
  });

  it("enforces both runtime and storage limits even when they differ", () => {
    const r = outer(signSnapshot({ long: "é".repeat(200) }, snapshot.privateKey));
    const recordBytes = Buffer.byteLength(canonicalize(r));
    withDb((store, db) => {
      seed(db, [r]);
      const strict = config({ maxRecordBytes: recordBytes - 1, maxStringBytes: recordBytes - 1 });
      expect(new AuditRuntime(store, strict).reconstruct(withHead(r)).status).toBe("UNVERIFIED");
      expect(new AuditRuntime(store).reconstruct(withHead(r)).status).toBe("VERIFIED");
    });
    const strictStorage = config({ maxRecordBytes: recordBytes - 1, maxStringBytes: recordBytes - 1 });
    withDb((store, db) => {
      seed(db, [r]);
      expect(new AuditRuntime(store).reconstruct(withHead(r)).status).toBe("UNVERIFIED");
    }, strictStorage);
  });

  it("checks exact aggregate canonical byte budgets for Unicode and escapes", () => {
    const r = outer(signSnapshot({ text: "é😀\uD800\\\"\u0000" }, snapshot.privateKey));
    const s = appendAudit(chainId, 1, r, signSnapshot({ x: 2 }, snapshot.privateKey), lineage.privateKey);
    const bytes = Buffer.byteLength(canonicalize([r, s]), "utf8");
    for (const delta of [-1, 0, 1]) {
      const limits = config({ maxHistoryBytes: bytes + delta, maxRecordBytes: bytes + delta, maxStringBytes: bytes + delta });
      withDb((store, db) => {
        seed(db, [r, s]);
        expect(new AuditRuntime(store, limits).reconstruct(withHead(s)).status).toBe(delta < 0 ? "UNVERIFIED" : "VERIFIED");
      }, limits);
    }
  });

  it("rejects noncanonical row text even when its stored raw hash is correct", () => {
    withDb((store, db) => {
      seed(db, [first]);
      const text = " " + canonicalize(first);
      const rawHash = createHash("sha256").update(text, "utf8").digest("hex");
      db.prepare("UPDATE audit_history SET record=?, record_digest=? WHERE sequence=0").run(text, rawHash);
      db.prepare("UPDATE history_checkpoints SET head=?").run(rawHash);
      expect(new AuditRuntime(store).reconstruct({ ...trust, expectedHead: rawHash }).status).toBe("UNVERIFIED");
    });
  });

  it("reads the committed head while another connection has reserved a write lock", () => {
    withDb((store, db) => {
      seed(db, [first]);
      db.exec("BEGIN IMMEDIATE");
      try {
        db.prepare("UPDATE history_checkpoints SET head=?").run(digest(second));
        expect(new AuditRuntime(store).reconstruct(withHead(first)).status).toBe("VERIFIED");
        expect(new AuditRuntime(store).reconstruct(withHead(second)).status).toBe("UNVERIFIED");
      } finally { db.exec("ROLLBACK"); }
      expect(new AuditRuntime(store).reconstruct(withHead(first)).status).toBe("VERIFIED");
    });
  });

  it("pins checkpoint and rows to one WAL snapshot across a genuine concurrent append", () => {
    withDb((store, db, path) => {
      db.exec("PRAGMA journal_mode=WAL");
      seed(db, [first]);
      const concurrentStore = new SqliteAuditHistory(path);
      try {
        const original = store.readCheckpoint.bind(store);
        let calls = 0;
        const spy = vi.spyOn(store, "readCheckpoint").mockImplementation(id => {
          const checkpoint = original(id);
          if (++calls === 2) {
            const result = new AuditRuntimeWriter(concurrentStore).append(second, withHead(first));
            expect(result.status).toBe("COMMITTED");
          }
          return checkpoint;
        });
        const runtime = new AuditRuntime(store);
        const old = runtime.reconstruct(withHead(first));
        expect(old.status).toBe("VERIFIED");
        if (old.status === "VERIFIED") expect(old.history.length).toBe(1);
        expect(calls).toBe(2);
        spy.mockRestore();
        expect(runtime.reconstruct(withHead(first)).status).toBe("UNVERIFIED");
        expect(runtime.reconstruct(withHead(second)).status).toBe("VERIFIED");
      } finally { concurrentStore.close(); }
    });
  });

  it("does not mix a head discovered before the read transaction with a newer snapshot", () => {
    withDb((store, db, path) => {
      db.exec("PRAGMA journal_mode=WAL");
      seed(db, [first]);
      const concurrentStore = new SqliteAuditHistory(path);
      try {
        const original = store.readCheckpoint.bind(store);
        vi.spyOn(store, "readCheckpoint").mockImplementationOnce(id => {
          const checkpoint = original(id);
          expect(new AuditRuntimeWriter(concurrentStore).append(second, withHead(first)).status).toBe("COMMITTED");
          return checkpoint;
        });
        const runtime = new AuditRuntime(store);
        expect(runtime.reconstruct(withHead(first)).status).toBe("UNVERIFIED");
        expect(runtime.reconstruct(withHead(second)).status).toBe("VERIFIED");
      } finally { concurrentStore.close(); }
    });
  });
});
