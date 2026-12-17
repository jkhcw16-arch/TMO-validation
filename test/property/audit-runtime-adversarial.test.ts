
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditRuntime,
  type AuditRuntimeTrust
} from "../../src/validation/audit-runtime";

import {
  SqliteAuditHistory
} from "../../src/validation/sqlite-audit-history";

import {
  appendAudit,
  verifyLineage
} from "../../src/validation/audit-lineage";

import {
  signSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  signAudit
} from "../../src/validation/signed-audit";

import {
  createImmutableSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  digest
} from "../../src/validation/canonical";

const lineage =
  generateKeyPairSync("ed25519");

const snapshot =
  generateKeyPairSync("ed25519");

const unauthorized =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-runtime-adversarial";

function withStore(
  run: (
    store: SqliteAuditHistory,
    runtime: AuditRuntime
  ) => void
): void {
  const store = new SqliteAuditHistory(":memory:");

  try {
    run(store, new AuditRuntime(store));
  } finally {
    store.close();
  }
}

function trust(
  expectedHead: string
): AuditRuntimeTrust {
  return {
    chainId,
    expectedHead,
    lineageKey: lineage.publicKey,
    snapshotKey: snapshot.publicKey
  };
}

function initialize(
  store: SqliteAuditHistory,
  data: unknown
) {
  const record = appendAudit(
    chainId,
    0,
    null,
    data,
    lineage.privateKey
  );

  expect(
    store.initialize(record, {
      chainId,
      expectedHead: digest(record),
      publicKey: lineage.publicKey
    })
  ).toBe(true);

  return record;
}

describe("audit runtime independent authentication", () => {
  it("verifies independently signed lineage and snapshot", () => {
    withStore((store, runtime) => {
      const signed = signSnapshot(
        { value: 10 },
        snapshot.privateKey
      );

      const first = initialize(store, signed);

      const result = runtime.reconstruct(
        trust(digest(first))
      );

      expect(result.status).toBe("VERIFIED");
    });
  });

  it("rejects swapped verification keys", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          snapshot.privateKey
        )
      );

      expect(
        runtime.reconstruct({
          ...trust(digest(first)),
          lineageKey: snapshot.publicKey,
          snapshotKey: lineage.publicKey
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects lineage key substitution for snapshot key", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          lineage.privateKey
        )
      );

      expect(
        verifyLineage(
          [first],
          chainId,
          lineage.publicKey,
          digest(first)
        )
      ).toBe(true);

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects unauthorized nested signatures", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          unauthorized.privateKey
        )
      );

      expect(
        verifyLineage(
          [first],
          chainId,
          lineage.publicKey,
          digest(first)
        )
      ).toBe(true);

      const result = runtime.reconstruct(
        trust(digest(first))
      );

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
    });
  });

  it("rejects modified nested snapshot payload", () => {
    withStore((store, runtime) => {
      const signed = signSnapshot(
        { value: 10 },
        snapshot.privateKey
      );

      const first = initialize(store, {
        ...signed,
        payload: "{}"
      });

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects modified nested snapshot signature", () => {
    withStore((store, runtime) => {
      const signed = signSnapshot(
        { value: 10 },
        snapshot.privateKey
      );

      const first = initialize(store, {
        ...signed,
        signature: Buffer.alloc(64).toString("base64")
      });

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects a signed snapshot with inconsistent inner digest", () => {
    withStore((store, runtime) => {
      const malformed = signAudit(
        {
          schema: "TMO_SIGNED_SNAPSHOT_V1",
          snapshot: {
            value: { value: 999 },
            digest: digest({ value: 10 })
          }
        },
        snapshot.privateKey
      );

      const first = initialize(
        store,
        malformed
      );

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects unsupported nested snapshot schema", () => {
    withStore((store, runtime) => {
      const unsupported = signAudit(
        {
          schema: "UNSUPPORTED_SCHEMA",
          snapshot: createImmutableSnapshot({
            value: 10
          })
        },
        snapshot.privateKey
      );

      const first = initialize(
        store,
        unsupported
      );

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects additional signed snapshot fields", () => {
    withStore((store, runtime) => {
      const malformed = signAudit(
        {
          schema: "TMO_SIGNED_SNAPSHOT_V1",
          snapshot: createImmutableSnapshot({
            value: 10
          }),
          unexpected: true
        },
        snapshot.privateKey
      );

      const first = initialize(
        store,
        malformed
      );

      expect(
        runtime.reconstruct(
          trust(digest(first))
        ).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects mixed trusted and unauthorized snapshots", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          snapshot.privateKey
        )
      );

      const second = appendAudit(
        chainId,
        1,
        first,
        signSnapshot(
          { value: 20 },
          unauthorized.privateKey
        ),
        lineage.privateKey
      );

      expect(
        store.append(
          chainId,
          second,
          lineage.publicKey,
          digest(first)
        )
      ).toBe(true);

      expect(
        verifyLineage(
          [first, second],
          chainId,
          lineage.publicKey,
          digest(second)
        )
      ).toBe(true);

      const result = runtime.reconstruct(
        trust(digest(second))
      );

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
    });
  });

  it("rejects a nested signature even after valid later records", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          snapshot.privateKey
        )
      );

      const second = appendAudit(
        chainId,
        1,
        first,
        signSnapshot(
          { value: 20 },
          unauthorized.privateKey
        ),
        lineage.privateKey
      );

      const third = appendAudit(
        chainId,
        2,
        second,
        signSnapshot(
          { value: 30 },
          snapshot.privateKey
        ),
        lineage.privateKey
      );

      expect(
        store.append(
          chainId,
          second,
          lineage.publicKey,
          digest(first)
        )
      ).toBe(true);

      expect(
        store.append(
          chainId,
          third,
          lineage.publicKey,
          digest(second)
        )
      ).toBe(true);

      const result = runtime.reconstruct(
        trust(digest(third))
      );

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
    });
  });

  it("does not convert authenticated uncertainty into validity", () => {
    withStore((store, runtime) => {
      const original = {
        status: "INDETERMINATE",
        limitations: [
          "Independent verification pending"
        ],
        evidence: []
      };

      const first = initialize(
        store,
        signSnapshot(
          original,
          snapshot.privateKey
        )
      );

      const result = runtime.reconstruct(
        trust(digest(first))
      );

      expect(result.status).toBe("VERIFIED");

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries[0]?.snapshot.value
      ).toEqual(original);
    });
  });

  it("documents that identical configured keys are currently permitted", () => {
    withStore((store, runtime) => {
      const first = initialize(
        store,
        signSnapshot(
          { value: 10 },
          lineage.privateKey
        )
      );

      const result = runtime.reconstruct({
        ...trust(digest(first)),
        snapshotKey: lineage.publicKey
      });

      expect(result.status).toBe("VERIFIED");
    });
  });

  it("documents that snapshot reuse is not semantic replay detection", () => {
    withStore((store, runtime) => {
      const signed = signSnapshot(
        { value: 10 },
        snapshot.privateKey
      );

      const first = initialize(store, signed);

      const second = appendAudit(
        chainId,
        1,
        first,
        signed,
        lineage.privateKey
      );

      expect(
        store.append(
          chainId,
          second,
          lineage.publicKey,
          digest(first)
        )
      ).toBe(true);

      const result = runtime.reconstruct(
        trust(digest(second))
      );

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(result.history.length).toBe(2);

      expect(
        result.history.entries[0]?.snapshot.digest
      ).toBe(
        result.history.entries[1]?.snapshot.digest
      );

      expect(
        result.history.entries[0]?.recordDigest
      ).not.toBe(
        result.history.entries[1]?.recordDigest
      );
    });
  });
});
