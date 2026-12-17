
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  AuditRuntime,
  AUDIT_RUNTIME_VERSION,
  type AuditRuntimeTrust
} from "../../src/validation/audit-runtime";

import {
  SqliteAuditHistory
} from "../../src/validation/sqlite-audit-history";

import {
  appendAudit
} from "../../src/validation/audit-lineage";

import {
  signSnapshot
} from "../../src/validation/signed-snapshot-audit";

import {
  verifyFrozenSnapshot
} from "../../src/validation/immutable-snapshot";

import {
  digest
} from "../../src/validation/canonical";

const lineageKeys =
  generateKeyPairSync("ed25519");

const snapshotKeys =
  generateKeyPairSync("ed25519");

const unauthorized =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-runtime";

function fixture() {
  const firstValue = {
    event: 0,
    value: 10,
    status: "VALID",
    limitations: []
  };

  const secondValue = {
    event: 1,
    value: 20,
    status: "INDETERMINATE",
    limitations: ["Verification pending"]
  };

  const first = appendAudit(
    chainId,
    0,
    null,
    signSnapshot(
      firstValue,
      snapshotKeys.privateKey
    ),
    lineageKeys.privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    signSnapshot(
      secondValue,
      snapshotKeys.privateKey
    ),
    lineageKeys.privateKey
  );

  const trust: AuditRuntimeTrust = {
    chainId,
    lineageKey: lineageKeys.publicKey,
    snapshotKey: snapshotKeys.publicKey,
    expectedHead: digest(second)
  };

  return {
    first,
    second,
    firstValue,
    secondValue,
    trust
  };
}

function populate(
  store: SqliteAuditHistory,
  f: ReturnType<typeof fixture>
): void {
  expect(
    store.initialize(f.first, {
      chainId,
      publicKey: lineageKeys.publicKey,
      expectedHead: digest(f.first)
    })
  ).toBe(true);

  expect(
    store.append(
      chainId,
      f.second,
      lineageKeys.publicKey,
      digest(f.first)
    )
  ).toBe(true);
}

function withRuntime(
  run: (
    runtime: AuditRuntime,
    store: SqliteAuditHistory,
    f: ReturnType<typeof fixture>
  ) => void
): void {
  const store = new SqliteAuditHistory(":memory:");
  const f = fixture();

  try {
    populate(store, f);
    run(new AuditRuntime(store), store, f);
  } finally {
    store.close();
  }
}

describe("authenticated audit runtime", () => {
  it("exposes the runtime version", () => {
    expect(AUDIT_RUNTIME_VERSION).toBe("1.0.0");
  });

  it("reconstructs authenticated history", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      expect(result.status).toBe("VERIFIED");

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(result.history.version).toBe(
        AUDIT_RUNTIME_VERSION
      );

      expect(result.history.chainId).toBe(chainId);
      expect(result.history.length).toBe(2);
      expect(result.history.head).toBe(digest(f.second));
    });
  });

  it("preserves original snapshot content", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries.map(
          entry => entry.snapshot.value
        )
      ).toEqual([
        f.firstValue,
        f.secondValue
      ]);
    });
  });

  it("preserves historical sequence positions", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries.map(
          entry => entry.sequence
        )
      ).toEqual([0, 1]);
    });
  });

  it("preserves signed record digests", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries.map(
          entry => entry.recordDigest
        )
      ).toEqual([
        digest(f.first),
        digest(f.second)
      ]);
    });
  });

  it("preserves snapshot digests", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries.map(
          entry => entry.snapshot.digest
        )
      ).toEqual([
        digest(f.firstValue),
        digest(f.secondValue)
      ]);
    });
  });

  it("preserves indeterminate status and limitations", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries[1]?.snapshot.value
      ).toEqual({
        event: 1,
        value: 20,
        status: "INDETERMINATE",
        limitations: ["Verification pending"]
      });
    });
  });

  it("returns immutable reconstructed history", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct(f.trust);

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(Object.isFrozen(result)).toBe(true);
      expect(Object.isFrozen(result.history)).toBe(true);

      expect(
        Object.isFrozen(result.history.entries)
      ).toBe(true);

      expect(
        result.history.entries.every(
          entry => Object.isFrozen(entry)
        )
      ).toBe(true);

      expect(
        result.history.entries.every(
          entry => verifyFrozenSnapshot(entry.snapshot)
        )
      ).toBe(true);
    });
  });

  it("rejects an incorrect trusted head", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          expectedHead: "0".repeat(64)
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects a stale trusted head", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          expectedHead: digest(f.first)
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects an incorrect chain identity", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          chainId: "different-chain"
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects an empty chain identity", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          chainId: ""
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects an unauthorized lineage key", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          lineageKey: unauthorized.publicKey
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects an unauthorized snapshot key", () => {
    withRuntime((runtime, _store, f) => {
      const result = runtime.reconstruct({
        ...f.trust,
        snapshotKey: unauthorized.publicKey
      });

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
    });
  });

  it("rejects private verification keys", () => {
    withRuntime((runtime, _store, f) => {
      expect(
        runtime.reconstruct({
          ...f.trust,
          lineageKey: lineageKeys.privateKey
        }).status
      ).toBe("UNVERIFIED");

      expect(
        runtime.reconstruct({
          ...f.trust,
          snapshotKey: snapshotKeys.privateKey
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects unsupported verification algorithms", () => {
    withRuntime((runtime, _store, f) => {
      const ec = generateKeyPairSync("ec", {
        namedCurve: "prime256v1"
      });

      expect(
        runtime.reconstruct({
          ...f.trust,
          snapshotKey: ec.publicKey
        }).status
      ).toBe("UNVERIFIED");
    });
  });

  it("rejects missing historical state", () => {
    const store = new SqliteAuditHistory(":memory:");

    try {
      const runtime = new AuditRuntime(store);

      expect(
        runtime.reconstruct(fixture().trust).status
      ).toBe("UNVERIFIED");
    } finally {
      store.close();
    }
  });

  it("rejects reconstruction from a closed store", () => {
    const store = new SqliteAuditHistory(":memory:");
    const f = fixture();

    try {
      populate(store, f);
    } finally {
      store.close();
    }

    const runtime = new AuditRuntime(store);

    expect(
      runtime.reconstruct(f.trust).status
    ).toBe("UNVERIFIED");
  });

  it("returns no partial history on nested verification failure", () => {
    const store = new SqliteAuditHistory(":memory:");
    const f = fixture();

    try {
      expect(
        store.initialize(f.first, {
          chainId,
          publicKey: lineageKeys.publicKey,
          expectedHead: digest(f.first)
        })
      ).toBe(true);

      const invalid = appendAudit(
        chainId,
        1,
        f.first,
        { unsigned: true },
        lineageKeys.privateKey
      );

      expect(
        store.append(
          chainId,
          invalid,
          lineageKeys.publicKey,
          digest(f.first)
        )
      ).toBe(true);

      const runtime = new AuditRuntime(store);

      const result = runtime.reconstruct({
        ...f.trust,
        expectedHead: digest(invalid)
      });

      expect(result.status).toBe("UNVERIFIED");
      expect(result).not.toHaveProperty("history");
      expect(Object.isFrozen(result)).toBe(true);
    } finally {
      store.close();
    }
  });

  it("reconstructs authenticated history after reopening", () => {
    const directory = mkdtempSync(
      join(tmpdir(), "tmo-runtime-")
    );

    const path = join(directory, "history.db");
    const f = fixture();

    try {
      const initial = new SqliteAuditHistory(path);

      try {
        populate(initial, f);
      } finally {
        initial.close();
      }

      const reopened = new SqliteAuditHistory(path);

      try {
        const runtime = new AuditRuntime(reopened);
        const result = runtime.reconstruct(f.trust);

        if (result.status !== "VERIFIED") {
          throw new Error(result.reason);
        }

        expect(result.history.length).toBe(2);

        expect(
          result.history.entries.map(
            entry => entry.snapshot.value
          )
        ).toEqual([
          f.firstValue,
          f.secondValue
        ]);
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
