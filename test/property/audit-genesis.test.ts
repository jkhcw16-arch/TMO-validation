import { describe, it, expect } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { initializeGenesis } from "../../src/validation/audit-genesis";
import { appendAudit } from "../../src/validation/audit-lineage";
import { digest } from "../../src/validation/canonical";
import type {
  AuditCheckpoint,
  CheckpointStore
} from "../../src/validation/audit-checkpoint";

const { privateKey, publicKey } =
  generateKeyPairSync("ed25519");

const chainId = "genesis-test";

const genesis = appendAudit(
  chainId,
  0,
  null,
  { event: "GENESIS" },
  privateKey
);

const trust = {
  chainId,
  expectedHead: digest(genesis),
  publicKey
};

function createStore(): CheckpointStore {
  const records = new Map<string, AuditCheckpoint>();

  return {
    async read(id) {
      return records.get(id) ?? null;
    },

    async compareAndSet(id, expected, next) {
      const current = records.get(id) ?? null;

      if (
        current?.length !== expected?.length ||
        current?.head !== expected?.head
      ) {
        return false;
      }

      records.set(id, { ...next });
      return true;
    }
  };
}

describe("trusted genesis initialization", () => {
  it("accepts authorized genesis", async () => {
    const store = createStore();

    expect(
      await initializeGenesis(genesis, trust, store)
    ).toBe(true);

    expect(await store.read(chainId)).toEqual({
      length: 1,
      head: trust.expectedHead
    });
  });

  it("rejects duplicate initialization", async () => {
    const store = createStore();

    expect(
      await initializeGenesis(genesis, trust, store)
    ).toBe(true);

    expect(
      await initializeGenesis(genesis, trust, store)
    ).toBe(false);
  });

  it("rejects an unauthorized signing key", async () => {
    const other = generateKeyPairSync("ed25519");

    expect(
      await initializeGenesis(
        genesis,
        { ...trust, publicKey: other.publicKey },
        createStore()
      )
    ).toBe(false);
  });

  it("rejects an incorrect authorized digest", async () => {
    expect(
      await initializeGenesis(
        genesis,
        { ...trust, expectedHead: "0".repeat(64) },
        createStore()
      )
    ).toBe(false);
  });

  it("rejects a modified genesis record", async () => {
    const modified = {
      ...genesis,
      payload: "{}"
    };

    expect(
      await initializeGenesis(
        modified,
        trust,
        createStore()
      )
    ).toBe(false);
  });

  it("rejects an incorrect chain identifier", async () => {
    expect(
      await initializeGenesis(
        genesis,
        { ...trust, chainId: "wrong-chain" },
        createStore()
      )
    ).toBe(false);
  });

  it("rejects a nonzero sequence", async () => {
    const second = appendAudit(
      chainId,
      1,
      genesis,
      { event: "SECOND" },
      privateKey
    );

    expect(
      await initializeGenesis(
        second,
        { ...trust, expectedHead: digest(second) },
        createStore()
      )
    ).toBe(false);
  });

  it("allows only one concurrent initialization", async () => {
    const store = createStore();

    const results = await Promise.all([
      initializeGenesis(genesis, trust, store),
      initializeGenesis(genesis, trust, store)
    ]);

    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("fails closed on storage failure", async () => {
    const store: CheckpointStore = {
      async read() {
        throw new Error("Storage unavailable");
      },

      async compareAndSet() {
        throw new Error("Storage unavailable");
      }
    };

    expect(
      await initializeGenesis(genesis, trust, store)
    ).toBe(false);
  });
});
