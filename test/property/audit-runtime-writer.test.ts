
import { describe, expect, it, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditRuntimeWriter,
  type AuditGenesisTrust,
  type AuditAppendTrust
} from "../../src/validation/audit-runtime-writer";

import {
  AuditRuntime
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
  digest
} from "../../src/validation/canonical";

const lineage =
  generateKeyPairSync("ed25519");

const snapshot =
  generateKeyPairSync("ed25519");

const unauthorized =
  generateKeyPairSync("ed25519");

const chainId = "synthetic-runtime-writer";

function fixture() {
  const firstValue = {
    event: 0,
    value: 10,
    status: "VALID"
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
      snapshot.privateKey
    ),
    lineage.privateKey
  );

  const second = appendAudit(
    chainId,
    1,
    first,
    signSnapshot(
      secondValue,
      snapshot.privateKey
    ),
    lineage.privateKey
  );

  const genesisTrust: AuditGenesisTrust = {
    chainId,
    lineageKey: lineage.publicKey,
    snapshotKey: snapshot.publicKey,
    expectedGenesisHead: digest(first)
  };

  const appendTrust: AuditAppendTrust = {
    chainId,
    lineageKey: lineage.publicKey,
    snapshotKey: snapshot.publicKey,
    expectedHead: digest(first)
  };

  return {
    first,
    second,
    firstValue,
    secondValue,
    genesisTrust,
    appendTrust
  };
}

function withWriter(
  run: (
    writer: AuditRuntimeWriter,
    store: SqliteAuditHistory,
    f: ReturnType<typeof fixture>
  ) => void
): void {
  const store = new SqliteAuditHistory(":memory:");

  try {
    run(
      new AuditRuntimeWriter(store),
      store,
      fixture()
    );
  } finally {
    vi.restoreAllMocks();
    store.close();
  }
}

function initialize(
  writer: AuditRuntimeWriter,
  f: ReturnType<typeof fixture>
): void {
  expect(
    writer.initialize(
      f.first,
      f.genesisTrust
    ).status
  ).toBe("COMMITTED");
}

describe("authenticated audit runtime writer", () => {
  it("commits authenticated genesis", () => {
    withWriter((writer, store, f) => {
      const result = writer.initialize(
        f.first,
        f.genesisTrust
      );

      expect(result).toEqual({
        status: "COMMITTED",
        chainId,
        sequence: 0,
        head: digest(f.first),
        snapshotDigest: digest(f.firstValue)
      });

      expect(
        store.readCheckpoint(chainId)
      ).toEqual({
        length: 1,
        head: digest(f.first)
      });
    });
  });

  it("commits an authenticated append", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const result = writer.append(
        f.second,
        f.appendTrust
      );

      expect(result).toEqual({
        status: "COMMITTED",
        chainId,
        sequence: 1,
        head: digest(f.second),
        snapshotDigest: digest(f.secondValue)
      });

      expect(
        store.readCheckpoint(chainId)
      ).toEqual({
        length: 2,
        head: digest(f.second)
      });
    });
  });

  it("preserves uncertainty after persistence", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("COMMITTED");

      const runtime = new AuditRuntime(store);

      const result = runtime.reconstruct({
        ...f.appendTrust,
        expectedHead: digest(f.second)
      });

      if (result.status !== "VERIFIED") {
        throw new Error(result.reason);
      }

      expect(
        result.history.entries[1]?.snapshot.value
      ).toEqual(f.secondValue);
    });
  });

  it("rejects incorrect genesis digest", () => {
    withWriter((writer, store, f) => {
      const result = writer.initialize(
        f.first,
        {
          ...f.genesisTrust,
          expectedGenesisHead: "0".repeat(64)
        }
      );

      expect(result.status).toBe("REJECTED");
      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects unauthorized genesis lineage key", () => {
    withWriter((writer, store, f) => {
      expect(
        writer.initialize(f.first, {
          ...f.genesisTrust,
          lineageKey: unauthorized.publicKey
        }).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects unauthorized genesis snapshot key", () => {
    withWriter((writer, store, f) => {
      expect(
        writer.initialize(f.first, {
          ...f.genesisTrust,
          snapshotKey: unauthorized.publicKey
        }).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects unsigned genesis snapshot", () => {
    withWriter((writer, store, f) => {
      const invalid = appendAudit(
        chainId,
        0,
        null,
        { unsigned: true },
        lineage.privateKey
      );

      expect(
        writer.initialize(invalid, {
          ...f.genesisTrust,
          expectedGenesisHead: digest(invalid)
        }).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects malformed genesis input", () => {
    withWriter((writer, store, f) => {
      expect(
        writer.initialize(
          null,
          f.genesisTrust
        ).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects private verification keys", () => {
    withWriter((writer, store, f) => {
      expect(
        writer.initialize(f.first, {
          ...f.genesisTrust,
          lineageKey: lineage.privateKey
        }).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("does not overwrite existing genesis", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("UNCONFIRMED");

      expect(
        store.readCheckpoint(chainId)
      ).toEqual({
        length: 1,
        head: digest(f.first)
      });
    });
  });

  it("rejects append without genesis", () => {
    withWriter((writer, store, f) => {
      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("rejects append against a stale head", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("COMMITTED");

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(
        store.readCheckpoint(chainId)
      ).toEqual({
        length: 2,
        head: digest(f.second)
      });
    });
  });

  it("rejects skipped sequence positions", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const skipped = appendAudit(
        chainId,
        2,
        f.first,
        signSnapshot(
          { value: 30 },
          snapshot.privateKey
        ),
        lineage.privateKey
      );

      expect(
        writer.append(
          skipped,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(
        store.readCheckpoint(chainId)?.length
      ).toBe(1);
    });
  });

  it("rejects incorrect predecessor linkage", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const alternative = appendAudit(
        chainId,
        0,
        null,
        signSnapshot(
          { value: 999 },
          snapshot.privateKey
        ),
        lineage.privateKey
      );

      const invalid = appendAudit(
        chainId,
        1,
        alternative,
        signSnapshot(
          { value: 20 },
          snapshot.privateKey
        ),
        lineage.privateKey
      );

      expect(
        writer.append(
          invalid,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(
        store.readCheckpoint(chainId)?.head
      ).toBe(digest(f.first));
    });
  });

  it("rejects an unauthorized candidate snapshot before persistence", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const invalid = appendAudit(
        chainId,
        1,
        f.first,
        signSnapshot(
          { value: 20 },
          unauthorized.privateKey
        ),
        lineage.privateKey
      );

      const persistence = vi.spyOn(
        store,
        "append"
      );

      expect(
        writer.append(
          invalid,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(persistence).not.toHaveBeenCalled();

      expect(
        store.readCheckpoint(chainId)?.length
      ).toBe(1);
    });
  });

  it("rejects an unauthorized candidate lineage signature", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const invalid = appendAudit(
        chainId,
        1,
        f.first,
        signSnapshot(
          { value: 20 },
          snapshot.privateKey
        ),
        unauthorized.privateKey
      );

      expect(
        writer.append(
          invalid,
          f.appendTrust
        ).status
      ).toBe("REJECTED");

      expect(
        store.readCheckpoint(chainId)?.length
      ).toBe(1);
    });
  });

  it("rejects append when existing nested history is invalid", () => {
    withWriter((writer, store, f) => {
      const invalidGenesis = appendAudit(
        chainId,
        0,
        null,
        signSnapshot(
          { value: 10 },
          unauthorized.privateKey
        ),
        lineage.privateKey
      );

      expect(
        store.initialize(invalidGenesis, {
          chainId,
          publicKey: lineage.publicKey,
          expectedHead: digest(invalidGenesis)
        })
      ).toBe(true);

      const candidate = appendAudit(
        chainId,
        1,
        invalidGenesis,
        signSnapshot(
          { value: 20 },
          snapshot.privateKey
        ),
        lineage.privateKey
      );

      expect(
        writer.append(candidate, {
          ...f.appendTrust,
          expectedHead: digest(invalidGenesis)
        }).status
      ).toBe("REJECTED");

      expect(
        store.readCheckpoint(chainId)?.length
      ).toBe(1);
    });
  });

  it("reports unconfirmed genesis persistence", () => {
    withWriter((writer, store, f) => {
      vi.spyOn(store, "initialize")
        .mockReturnValueOnce(false);

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("UNCONFIRMED");

      expect(store.readCheckpoint(chainId)).toBeNull();
    });
  });

  it("reports unconfirmed append persistence", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      vi.spyOn(store, "append")
        .mockReturnValueOnce(false);

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("UNCONFIRMED");

      expect(
        store.readCheckpoint(chainId)?.length
      ).toBe(1);
    });
  });

  it("reports uncertainty when genesis read-back fails", () => {
    withWriter((writer, store, f) => {
      vi.spyOn(store, "restore")
        .mockReturnValueOnce(null);

      expect(
        writer.initialize(
          f.first,
          f.genesisTrust
        ).status
      ).toBe("UNCONFIRMED");

      expect(
        store.readCheckpoint(chainId)?.head
      ).toBe(digest(f.first));
    });
  });

  it("reports uncertainty when append read-back fails", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      const restore = store.restore.bind(store);
      let calls = 0;

      vi.spyOn(store, "restore")
        .mockImplementation(
          (id, key, head) => {
            calls++;

            if (calls === 3) {
              return null;
            }

            return restore(id, key, head);
          }
        );

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("UNCONFIRMED");

      expect(
        store.readCheckpoint(chainId)?.head
      ).toBe(digest(f.second));
    });
  });

  it("reports uncertainty when persistence throws", () => {
    withWriter((writer, store, f) => {
      initialize(writer, f);

      vi.spyOn(store, "append")
        .mockImplementationOnce(() => {
          throw new Error("Synthetic storage failure");
        });

      expect(
        writer.append(
          f.second,
          f.appendTrust
        ).status
      ).toBe("UNCONFIRMED");
    });
  });

  it("returns immutable write outcomes", () => {
    withWriter((writer, _store, f) => {
      const committed = writer.initialize(
        f.first,
        f.genesisTrust
      );

      const rejected = writer.append(
        null,
        f.appendTrust
      );

      const unconfirmed = writer.initialize(
        f.first,
        f.genesisTrust
      );

      expect(committed.status).toBe("COMMITTED");
      expect(rejected.status).toBe("REJECTED");
      expect(unconfirmed.status).toBe("UNCONFIRMED");

      expect(Object.isFrozen(committed)).toBe(true);
      expect(Object.isFrozen(rejected)).toBe(true);
      expect(Object.isFrozen(unconfirmed)).toBe(true);
    });
  });

  it("reconciles an unconfirmed write through authenticated retrieval", () => {
    withWriter((writer, store, f) => {
      vi.spyOn(store, "restore")
        .mockReturnValueOnce(null);

      const write = writer.initialize(
        f.first,
        f.genesisTrust
      );

      expect(write.status).toBe("UNCONFIRMED");

      const runtime = new AuditRuntime(store);

      const recovered = runtime.reconstruct({
        ...f.appendTrust,
        expectedHead: digest(f.first)
      });

      expect(recovered.status).toBe("VERIFIED");

      if (recovered.status !== "VERIFIED") {
        throw new Error(recovered.reason);
      }

      expect(recovered.history.length).toBe(1);

      expect(
        recovered.history.entries[0]?.snapshot.value
      ).toEqual(f.firstValue);
    });
  });
});
