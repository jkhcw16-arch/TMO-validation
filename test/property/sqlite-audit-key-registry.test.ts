
import {
  afterEach,
  describe,
  expect,
  it
} from "vitest";

import { generateKeyPairSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  AuditKeyRegistry,
  deriveAuditKeyId
} from "../../src/validation/audit-key-registry";

import {
  createAuditKeyRotation
} from "../../src/validation/audit-key-rotation";

import {
  captureAuditKeyRegistryState
} from "../../src/validation/audit-key-registry-state";

import {
  SQLITE_AUDIT_KEY_REGISTRY_VERSION,
  SqliteAuditKeyRegistry
} from "../../src/validation/sqlite-audit-key-registry";

import {
  signAudit
} from "../../src/validation/signed-audit";

const first = generateKeyPairSync("ed25519");
const second = generateKeyPairSync("ed25519");
const third = generateKeyPairSync("ed25519");

const registryId = "synthetic-audit-registry";
const effectiveAt = 3000;

const directories: string[] = [];
const stores = new Set<SqliteAuditKeyRegistry>();

function openStore(path: string) {
  const store = new SqliteAuditKeyRegistry(path);
  stores.add(store);
  return store;
}

function closeStore(store: SqliteAuditKeyRegistry) {
  store.close();
  stores.delete(store);
}

afterEach(() => {
  for (const store of stores) {
    try {
      store.close();
    } catch {
      // Store may already be closed.
    }
  }

  stores.clear();

  for (const directory of directories.splice(0)) {
    rmSync(directory, {
      recursive: true,
      force: true
    });
  }
});

function fixture(initialize = true) {
  const directory = mkdtempSync(
    join(tmpdir(), "tmo-key-registry-")
  );

  directories.push(directory);

  const path = join(directory, "registry.sqlite");
  const store = openStore(path);

  const registry = new AuditKeyRegistry();

  const predecessor = registry.register({
    publicKey: first.publicKey,
    purpose: "LINEAGE",
    validFrom: 1000,
    validUntil: 9000
  });

  const genesis =
    captureAuditKeyRegistryState(registry);

  const rotation = createAuditKeyRotation(
    first.privateKey,
    second.privateKey,
    "LINEAGE",
    effectiveAt,
    12000
  );

  if (initialize) {
    expect(store.initialize(
      registryId,
      genesis,
      genesis.digest
    ).status).toBe("COMMITTED");
  }

  return {
    path,
    store,
    genesis,
    rotation,
    predecessorId: predecessor.keyId,
    successorId: deriveAuditKeyId(
      second.publicKey
    )
  };
}

function executeSql(
  path: string,
  sql: string
): void {
  const db = new DatabaseSync(path);

  try {
    db.exec(sql);
  } finally {
    db.close();
  }
}

function checkpoint(
  store: SqliteAuditKeyRegistry
) {
  const result =
    store.readCheckpoint(registryId);

  expect(result).not.toBeNull();

  if (!result) {
    throw new Error("Missing registry checkpoint");
  }

  return result;
}

describe("Persistent registry initialization", () => {
  it("declares the storage version", () => {
    expect(SQLITE_AUDIT_KEY_REGISTRY_VERSION)
      .toBe("1.0.0");
  });

  it("commits trusted genesis", () => {
    const { store, genesis } = fixture(false);

    expect(store.initialize(
      registryId,
      genesis,
      genesis.digest
    )).toEqual({
      status: "COMMITTED",
      registryId,
      revision: 0,
      digest: genesis.digest
    });
  });

  it("persists the genesis checkpoint", () => {
    const { store, genesis } = fixture();

    expect(store.readCheckpoint(
      registryId
    )).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });

  it("rejects incorrect genesis digests", () => {
    const { store, genesis } = fixture(false);

    expect(store.initialize(
      registryId,
      genesis,
      "0".repeat(64)
    ).status).toBe("REJECTED");

    expect(store.readCheckpoint(
      registryId
    )).toBeNull();
  });

  it("rejects repeated initialization", () => {
    const { store, genesis } = fixture();

    expect(store.initialize(
      registryId,
      genesis,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("rejects invalid registry identities", () => {
    const { store, genesis } = fixture(false);

    expect(store.initialize(
      "",
      genesis,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("rejects malformed genesis state", () => {
    const { store, genesis } = fixture(false);

    expect(store.initialize(
      registryId,
      null,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("returns null for unknown registries", () => {
    const { store } = fixture();

    expect(store.readCheckpoint(
      "unknown-registry"
    )).toBeNull();
  });
});

describe("Transactional registry rotation", () => {
  it("commits authenticated rotation", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    const result = store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    expect(result.status).toBe("COMMITTED");

    if (result.status === "COMMITTED") {
      expect(result.revision).toBe(1);
      expect(result.digest)
        .not.toBe(genesis.digest);
    }
  });

  it("increments the registry revision", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    expect(checkpoint(store).revision)
      .toBe(1);
  });

  it("persists predecessor retirement", () => {
    const {
      store,
      genesis,
      rotation,
      predecessorId
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    const current = checkpoint(store);

    const result = store.restore(
      registryId,
      current.revision,
      current.digest
    );

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      const entry =
        result.registry.get(predecessorId);

      expect(entry?.status).toBe("RETIRED");
      expect(entry?.retiredAt).toBe(effectiveAt);
    }
  });

  it("persists successor activation", () => {
    const {
      store,
      genesis,
      rotation,
      successorId
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    const current = checkpoint(store);

    const result = store.restore(
      registryId,
      current.revision,
      current.digest
    );

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      const entry =
        result.registry.get(successorId);

      expect(entry?.status).toBe("ACTIVE");
      expect(entry?.validFrom).toBe(effectiveAt);
    }
  });

  it("rejects rotation without genesis", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture(false);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("rejects stale revisions", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("rejects incorrect expected digests", () => {
    const { store, rotation } = fixture();

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      "0".repeat(64)
    ).status).toBe("REJECTED");
  });

  it("rejects unauthorized rotation signatures", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    const invalid = {
      ...rotation,
      predecessorProof: signAudit(
        rotation.statement,
        third.privateKey
      )
    };

    expect(store.rotate(
      registryId,
      invalid,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("REJECTED");

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });

  it("rejects mismatched rotation timestamps", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt + 1,
      0,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("supports successive authenticated rotations", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("COMMITTED");

    const current = checkpoint(store);

    const next = createAuditKeyRotation(
      second.privateKey,
      third.privateKey,
      "LINEAGE",
      6000,
      15000
    );

    expect(store.rotate(
      registryId,
      next,
      6000,
      current.revision,
      current.digest
    ).status).toBe("COMMITTED");

    expect(checkpoint(store).revision)
      .toBe(2);
  });
});

describe("Persistent registry reconstruction", () => {
  it("restores trusted genesis", () => {
    const { store, genesis } = fixture();

    expect(store.restore(
      registryId,
      0,
      genesis.digest
    ).status).toBe("VERIFIED");
  });

  it("rejects incorrect trusted revisions", () => {
    const { store, genesis } = fixture();

    expect(store.restore(
      registryId,
      1,
      genesis.digest
    ).status).toBe("UNVERIFIED");
  });

  it("rejects incorrect trusted digests", () => {
    const { store } = fixture();

    expect(store.restore(
      registryId,
      0,
      "0".repeat(64)
    ).status).toBe("UNVERIFIED");
  });

  it("restores registry state after reopening", () => {
    const {
      path,
      store,
      genesis
    } = fixture();

    closeStore(store);

    const reopened = openStore(path);

    expect(reopened.restore(
      registryId,
      0,
      genesis.digest
    ).status).toBe("VERIFIED");
  });

  it("preserves rotated state after reopening", () => {
    const {
      path,
      store,
      genesis,
      rotation,
      predecessorId,
      successorId
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    const current = checkpoint(store);

    closeStore(store);

    const reopened = openStore(path);

    const result = reopened.restore(
      registryId,
      current.revision,
      current.digest
    );

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      expect(result.registry.get(
        predecessorId
      )?.status).toBe("RETIRED");

      expect(result.registry.get(
        successorId
      )?.status).toBe("ACTIVE");
    }
  });

  it("rejects rotation replay after reopening", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    );

    const current = checkpoint(store);

    closeStore(store);

    const reopened = openStore(path);

    expect(reopened.rotate(
      registryId,
      rotation,
      effectiveAt,
      current.revision,
      current.digest
    ).status).toBe("REJECTED");

    expect(checkpoint(reopened))
      .toEqual(current);
  });

  it("isolates restored registry mutations", () => {
    const {
      store,
      genesis,
      predecessorId
    } = fixture();

    const result = store.restore(
      registryId,
      0,
      genesis.digest
    );

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      result.registry.revoke(
        predecessorId,
        4000
      );
    }

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });

    const restored = store.restore(
      registryId,
      0,
      genesis.digest
    );

    if (restored.status !== "VERIFIED") {
      throw new Error(restored.reason);
    }

    expect(restored.registry.get(
      predecessorId
    )?.status).toBe("ACTIVE");
  });

  it("isolates independent registry identities", () => {
    const { store, genesis } = fixture();

    expect(store.initialize(
      "second-registry",
      genesis,
      genesis.digest
    ).status).toBe("COMMITTED");

    expect(store.readCheckpoint(
      "second-registry"
    )).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });
});

describe("Transactional failure recovery", () => {
  it("rolls back aborted genesis insertion", () => {
    const {
      path,
      store,
      genesis
    } = fixture(false);

    executeSql(path, `
      CREATE TRIGGER abort_genesis
      BEFORE INSERT ON audit_key_registries
      BEGIN
        SELECT RAISE(ABORT, 'injected failure');
      END;
    `);

    expect(store.initialize(
      registryId,
      genesis,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    expect(store.readCheckpoint(
      registryId
    )).toBeNull();
  });

  it("rejects silently ignored genesis insertion", () => {
    const {
      path,
      store,
      genesis
    } = fixture(false);

    executeSql(path, `
      CREATE TRIGGER ignore_genesis
      BEFORE INSERT ON audit_key_registries
      BEGIN
        SELECT RAISE(IGNORE);
      END;
    `);

    expect(store.initialize(
      registryId,
      genesis,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    expect(store.readCheckpoint(
      registryId
    )).toBeNull();
  });

  it("rolls back aborted rotation updates", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    executeSql(path, `
      CREATE TRIGGER abort_rotation
      BEFORE UPDATE ON audit_key_registries
      BEGIN
        SELECT RAISE(ABORT, 'injected failure');
      END;
    `);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });

  it("rejects silently ignored rotation updates", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    executeSql(path, `
      CREATE TRIGGER ignore_rotation
      BEFORE UPDATE ON audit_key_registries
      BEGIN
        SELECT RAISE(IGNORE);
      END;
    `);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });

  it("rolls back corrupted persisted state", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    executeSql(path, `
      CREATE TRIGGER corrupt_rotation
      AFTER UPDATE ON audit_key_registries
      BEGIN
        UPDATE audit_key_registries
        SET snapshot = '{}'
        WHERE registry_id = NEW.registry_id;
      END;
    `);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });
  });

  it("permits retry after database failure removal", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    executeSql(path, `
      CREATE TRIGGER temporary_failure
      BEFORE UPDATE ON audit_key_registries
      BEGIN
        SELECT RAISE(ABORT, 'temporary failure');
      END;
    `);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("UNCONFIRMED");

    executeSql(path, `
      DROP TRIGGER temporary_failure;
    `);

    expect(checkpoint(store)).toEqual({
      revision: 0,
      digest: genesis.digest
    });

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("COMMITTED");
  });

  it("rejects stale writes from another connection", () => {
    const {
      path,
      store,
      genesis,
      rotation
    } = fixture();

    const competing = openStore(path);

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("COMMITTED");

    expect(competing.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("REJECTED");
  });

  it("rejects corrupted stored snapshots", () => {
    const {
      path,
      store,
      genesis
    } = fixture();

    executeSql(path, `
      UPDATE audit_key_registries
      SET snapshot = '{}';
    `);

    expect(store.restore(
      registryId,
      0,
      genesis.digest
    ).status).toBe("UNVERIFIED");
  });

  it("rejects oversized stored snapshots", () => {
    const {
      path,
      store,
      genesis
    } = fixture();

    const db = new DatabaseSync(path);

    try {
      db.prepare(`
        UPDATE audit_key_registries
        SET snapshot = ?
      `).run("A".repeat(1100000));
    } finally {
      db.close();
    }

    expect(store.restore(
      registryId,
      0,
      genesis.digest
    ).status).toBe("UNVERIFIED");
  });

  it("rejects operations against closed storage", () => {
    const {
      store,
      genesis,
      rotation
    } = fixture();

    closeStore(store);

    expect(store.restore(
      registryId,
      0,
      genesis.digest
    ).status).toBe("UNVERIFIED");

    expect(store.rotate(
      registryId,
      rotation,
      effectiveAt,
      0,
      genesis.digest
    ).status).toBe("UNCONFIRMED");
  });
});
