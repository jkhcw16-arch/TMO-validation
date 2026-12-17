
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId
} from "../../src/validation/audit-key-registry";

import {
  createAuditKeyRotation
} from "../../src/validation/audit-key-rotation";

import {
  AUDIT_KEY_REGISTRY_STATE_SCHEMA,
  MAX_AUDIT_REGISTRY_KEYS,
  captureAuditKeyRegistryState,
  restoreAuditKeyRegistryState,
  verifyAuditKeyRegistryState
} from "../../src/validation/audit-key-registry-state";

import {
  canonicalize,
  digest
} from "../../src/validation/canonical";

const first = generateKeyPairSync("ed25519");
const second = generateKeyPairSync("ed25519");
const third = generateKeyPairSync("ed25519");

function fixture() {
  const registry = new AuditKeyRegistry();

  const firstEntry = registry.register({
    publicKey: first.publicKey,
    purpose: "LINEAGE",
    validFrom: 1000,
    validUntil: 9000
  });

  const secondEntry = registry.register({
    publicKey: second.publicKey,
    purpose: "SNAPSHOT",
    validFrom: 1000,
    validUntil: null
  });

  const thirdEntry = registry.register({
    publicKey: third.publicKey,
    purpose: "CHECKPOINT",
    validFrom: 1000,
    validUntil: 12000
  });

  registry.retire(secondEntry.keyId, 4000);
  registry.revoke(thirdEntry.keyId, 5000);

  const snapshot =
    captureAuditKeyRegistryState(registry);

  return {
    registry,
    snapshot,
    firstId: firstEntry.keyId,
    secondId: secondEntry.keyId,
    thirdId: thirdEntry.keyId
  };
}

function restore(
  input: unknown,
  trustedDigest: string
): AuditKeyRegistry {
  const result =
    restoreAuditKeyRegistryState(
      input,
      trustedDigest
    );

  expect(result.status).toBe("RESTORED");

  if (result.status !== "RESTORED") {
    throw new Error(result.reason);
  }

  return result.registry;
}

function rebound(state: unknown) {
  return {
    state,
    digest: digest(state)
  };
}

describe("Canonical registry serialization", () => {
  it("declares the registry state schema", () => {
    expect(AUDIT_KEY_REGISTRY_STATE_SCHEMA)
      .toBe("TMO_AUDIT_KEY_REGISTRY_STATE_V1");
  });

  it("declares the registry key limit", () => {
    expect(MAX_AUDIT_REGISTRY_KEYS)
      .toBe(1000);
  });

  it("captures all registered identities", () => {
    const { snapshot } = fixture();

    expect(snapshot.state.entries)
      .toHaveLength(3);
  });

  it("derives the canonical state digest", () => {
    const { snapshot } = fixture();

    expect(snapshot.digest)
      .toBe(digest(snapshot.state));

    expect(snapshot.digest)
      .toMatch(/^[a-f0-9]{64}$/);
  });

  it("produces deterministic snapshots", () => {
    const { registry, snapshot } = fixture();

    expect(
      captureAuditKeyRegistryState(registry)
    ).toEqual(snapshot);
  });

  it("sorts entries by key identity", () => {
    const { snapshot } = fixture();

    const ids = snapshot.state.entries.map(
      entry => entry.keyId
    );

    expect(ids).toEqual([...ids].sort());
  });

  it("is independent of registration order", () => {
    const a = new AuditKeyRegistry();
    const b = new AuditKeyRegistry();

    const registrations = [
      {
        publicKey: first.publicKey,
        purpose: "LINEAGE" as const,
        validFrom: 1000,
        validUntil: null
      },
      {
        publicKey: second.publicKey,
        purpose: "SNAPSHOT" as const,
        validFrom: 1000,
        validUntil: null
      }
    ];

    for (const registration of registrations) {
      a.register(registration);
    }

    for (const registration of
      [...registrations].reverse()) {
      b.register(registration);
    }

    expect(captureAuditKeyRegistryState(a))
      .toEqual(captureAuditKeyRegistryState(b));
  });

  it("captures immutable registry metadata", () => {
    const { snapshot } = fixture();

    expect(Object.isFrozen(snapshot))
      .toBe(true);

    expect(Object.isFrozen(snapshot.state))
      .toBe(true);

    expect(Object.isFrozen(snapshot.state.entries))
      .toBe(true);

    expect(snapshot.state.entries.every(
      Object.isFrozen
    )).toBe(true);
  });

  it("serializes public keys as canonical SPKI", () => {
    const { snapshot, firstId } = fixture();

    const entry = snapshot.state.entries.find(
      item => item.keyId === firstId
    );

    expect(entry?.publicKey)
      .toBe(first.publicKey.export({
        type: "spki",
        format: "der"
      }).toString("base64"));
  });

  it("supports an empty registry", () => {
    const snapshot =
      captureAuditKeyRegistryState(
        new AuditKeyRegistry()
      );

    expect(snapshot.state.entries)
      .toHaveLength(0);

    expect(verifyAuditKeyRegistryState(
      snapshot,
      snapshot.digest
    )).toBe(true);
  });
});

describe("Registry lifecycle reconstruction", () => {
  it("restores an authenticated state reference", () => {
    const { snapshot } = fixture();

    expect(restoreAuditKeyRegistryState(
      snapshot,
      snapshot.digest
    ).status).toBe("RESTORED");
  });

  it("restores active keys", () => {
    const { snapshot, firstId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.get(firstId)?.status)
      .toBe("ACTIVE");
  });

  it("restores retired keys", () => {
    const { snapshot, secondId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.get(secondId)?.status)
      .toBe("RETIRED");

    expect(registry.get(secondId)?.retiredAt)
      .toBe(4000);
  });

  it("restores revoked keys", () => {
    const { snapshot, thirdId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.get(thirdId)?.status)
      .toBe("REVOKED");

    expect(registry.get(thirdId)?.revokedAt)
      .toBe(5000);
  });

  it("preserves historical retirement authorization", () => {
    const { snapshot, secondId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.resolveHistorical(
      secondId,
      "SNAPSHOT",
      3999
    ).status).toBe("AUTHORIZED");

    expect(registry.resolveHistorical(
      secondId,
      "SNAPSHOT",
      4000
    ).status).toBe("DENIED");
  });

  it("preserves conservative revocation", () => {
    const { snapshot, thirdId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.resolveHistorical(
      thirdId,
      "CHECKPOINT",
      2000
    ).status).toBe("DENIED");
  });

  it("preserves authorization expiration", () => {
    const { snapshot, firstId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.resolveForSigning(
      firstId,
      "LINEAGE",
      8999
    ).status).toBe("AUTHORIZED");

    expect(registry.resolveForSigning(
      firstId,
      "LINEAGE",
      9000
    ).status).toBe("DENIED");
  });

  it("preserves purpose separation", () => {
    const { snapshot, firstId } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.resolveForSigning(
      firstId,
      "SNAPSHOT",
      2000
    ).status).toBe("DENIED");
  });

  it("restores retirement followed by revocation", () => {
    const { registry, secondId } = fixture();

    registry.revoke(secondId, 6000);

    const snapshot =
      captureAuditKeyRegistryState(registry);

    const restored = restore(
      snapshot,
      snapshot.digest
    );

    const entry = restored.get(secondId);

    expect(entry?.status).toBe("REVOKED");
    expect(entry?.retiredAt).toBe(4000);
    expect(entry?.revokedAt).toBe(6000);
  });

  it("preserves exact canonical state after reconstruction", () => {
    const { snapshot } = fixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    const reconstructed =
      captureAuditKeyRegistryState(registry);

    expect(canonicalize(reconstructed))
      .toBe(canonicalize(snapshot));
  });

  it("restores transported registry snapshots", () => {
    const { snapshot } = fixture();

    const transported = JSON.parse(
      JSON.stringify(snapshot)
    );

    expect(verifyAuditKeyRegistryState(
      transported,
      snapshot.digest
    )).toBe(true);
  });

  it("isolates reconstructed registry mutations", () => {
    const {
      registry,
      snapshot,
      firstId
    } = fixture();

    const restored = restore(
      snapshot,
      snapshot.digest
    );

    restored.revoke(firstId, 6000);

    expect(registry.get(firstId)?.status)
      .toBe("ACTIVE");

    expect(restored.get(firstId)?.status)
      .toBe("REVOKED");
  });
});

describe("Registry rotation reconstruction", () => {
  function rotatedFixture() {
    const registry = new AuditKeyRegistry();

    const predecessor = registry.register({
      publicKey: first.publicKey,
      purpose: "LINEAGE",
      validFrom: 1000,
      validUntil: 9000
    });

    const rotation = createAuditKeyRotation(
      first.privateKey,
      second.privateKey,
      "LINEAGE",
      3000,
      12000
    );

    expect(registry.rotate(
      rotation,
      3000
    ).status).toBe("COMMITTED");

    const snapshot =
      captureAuditKeyRegistryState(registry);

    return {
      snapshot,
      rotation,
      predecessorId: predecessor.keyId,
      successorId: deriveAuditKeyId(
        second.publicKey
      )
    };
  }

  it("restores both rotation participants", () => {
    const {
      snapshot,
      predecessorId,
      successorId
    } = rotatedFixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.get(predecessorId)?.status)
      .toBe("RETIRED");

    expect(registry.get(successorId)?.status)
      .toBe("ACTIVE");
  });

  it("preserves temporal succession boundaries", () => {
    const {
      snapshot,
      predecessorId,
      successorId
    } = rotatedFixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.resolveHistorical(
      predecessorId,
      "LINEAGE",
      2999
    ).status).toBe("AUTHORIZED");

    expect(registry.resolveHistorical(
      predecessorId,
      "LINEAGE",
      3000
    ).status).toBe("DENIED");

    expect(registry.resolveForSigning(
      successorId,
      "LINEAGE",
      3000
    ).status).toBe("AUTHORIZED");
  });

  it("rejects rotation replay after reconstruction", () => {
    const {
      snapshot,
      rotation
    } = rotatedFixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    expect(registry.rotate(
      rotation,
      3000
    ).status).toBe("REJECTED");
  });

  it("supports subsequent authorized rotation", () => {
    const { snapshot } = rotatedFixture();

    const registry = restore(
      snapshot,
      snapshot.digest
    );

    const next = createAuditKeyRotation(
      second.privateKey,
      third.privateKey,
      "LINEAGE",
      6000,
      15000
    );

    expect(registry.rotate(
      next,
      6000
    ).status).toBe("COMMITTED");

    expect(registry.list()).toHaveLength(3);
  });
});

describe("Registry digest and trust verification", () => {
  it("rejects incorrect trusted digests", () => {
    const { snapshot } = fixture();

    expect(verifyAuditKeyRegistryState(
      snapshot,
      "0".repeat(64)
    )).toBe(false);
  });

  it("rejects malformed trusted digests", () => {
    const { snapshot } = fixture();

    expect(verifyAuditKeyRegistryState(
      snapshot,
      "invalid"
    )).toBe(false);
  });

  it("rejects modified snapshot digests", () => {
    const { snapshot } = fixture();

    expect(verifyAuditKeyRegistryState(
      {
        ...snapshot,
        digest: "0".repeat(64)
      },
      snapshot.digest
    )).toBe(false);
  });

  it("rejects modified state content", () => {
    const { snapshot } = fixture();

    const modified = {
      ...snapshot,
      state: {
        ...snapshot.state,
        entries: snapshot.state.entries.map(
          entry => ({
            ...entry,
            validFrom: entry.validFrom + 1
          })
        )
      }
    };

    expect(verifyAuditKeyRegistryState(
      modified,
      snapshot.digest
    )).toBe(false);
  });

  it("rejects recomputed digests against the trusted reference", () => {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      entries: []
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      snapshot.digest
    )).toBe(false);
  });

  it("rejects an older state against a newer trusted digest", () => {
    const {
      registry,
      snapshot,
      firstId
    } = fixture();

    registry.revoke(firstId, 6000);

    const newer =
      captureAuditKeyRegistryState(registry);

    expect(verifyAuditKeyRegistryState(
      snapshot,
      newer.digest
    )).toBe(false);
  });

  it("documents reliance on externally trusted state", () => {
    const { snapshot } = fixture();

    const replacement = rebound({
      ...snapshot.state,
      entries: []
    });

    expect(verifyAuditKeyRegistryState(
      replacement,
      replacement.digest
    )).toBe(true);
  });
});

describe("Registry structural validation", () => {
  function rejectEntry(
    changes: Record<string, unknown>
  ) {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      entries: snapshot.state.entries.map(
        (entry, index) =>
          index === 0
            ? { ...entry, ...changes }
            : entry
      )
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      modified.digest
    )).toBe(false);
  }

  it("rejects unsupported schemas", () => {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      schema: "UNSUPPORTED"
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      modified.digest
    )).toBe(false);
  });

  it("rejects duplicate key identities", () => {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      entries: [
        ...snapshot.state.entries,
        ...snapshot.state.entries
      ]
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      modified.digest
    )).toBe(false);
  });

  it("rejects unordered entries", () => {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      entries: [
        ...snapshot.state.entries
      ].reverse()
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      modified.digest
    )).toBe(false);
  });

  it("rejects malformed key identities", () => {
    rejectEntry({
      keyId: "invalid"
    });
  });

  it("rejects substituted public keys", () => {
    const replacement =
      generateKeyPairSync("ed25519");

    rejectEntry({
      publicKey: replacement.publicKey.export({
        type: "spki",
        format: "der"
      }).toString("base64")
    });
  });

  it("rejects noncanonical key encoding", () => {
    const { snapshot } = fixture();

    rejectEntry({
      publicKey:
        snapshot.state.entries[0]!.publicKey + "\n"
    });
  });

  it("rejects unsupported key purposes", () => {
    rejectEntry({
      purpose: "UNKNOWN"
    });
  });

  it("rejects unsupported lifecycle states", () => {
    rejectEntry({
      status: "UNKNOWN"
    });
  });

  it("rejects invalid authorization periods", () => {
    rejectEntry({
      validFrom: 1000,
      validUntil: 999
    });
  });

  it("rejects active entries with retirement metadata", () => {
    rejectEntry({
      status: "ACTIVE",
      retiredAt: 4000,
      revokedAt: null
    });
  });

  it("rejects retired entries without retirement metadata", () => {
    rejectEntry({
      status: "RETIRED",
      retiredAt: null,
      revokedAt: null
    });
  });

  it("rejects revoked entries without revocation metadata", () => {
    rejectEntry({
      status: "REVOKED",
      revokedAt: null
    });
  });

  it("rejects reversed lifecycle chronology", () => {
    rejectEntry({
      status: "REVOKED",
      retiredAt: 5000,
      revokedAt: 4000
    });
  });

  it("rejects unexpected entry fields", () => {
    rejectEntry({
      unexpected: true
    });
  });
});

describe("Registry state input boundary", () => {
  it("rejects malformed snapshot envelopes", () => {
    for (const input of [
      null,
      {},
      [],
      42,
      "invalid"
    ]) {
      expect(verifyAuditKeyRegistryState(
        input,
        "0".repeat(64)
      )).toBe(false);
    }
  });

  it("rejects extra snapshot fields", () => {
    const { snapshot } = fixture();

    expect(verifyAuditKeyRegistryState(
      {
        ...snapshot,
        unexpected: true
      },
      snapshot.digest
    )).toBe(false);
  });

  it("rejects excessive entry collections", () => {
    const { snapshot } = fixture();

    const modified = rebound({
      ...snapshot.state,
      entries: Array.from(
        { length: MAX_AUDIT_REGISTRY_KEYS + 1 },
        () => snapshot.state.entries[0]!
      )
    });

    expect(verifyAuditKeyRegistryState(
      modified,
      modified.digest
    )).toBe(false);
  });

  it("rejects oversized serialized values", () => {
    const { snapshot } = fixture();

    const modified = {
      ...snapshot,
      state: {
        ...snapshot.state,
        entries: [{
          ...snapshot.state.entries[0],
          publicKey: "A".repeat(1100000)
        }]
      }
    };

    expect(verifyAuditKeyRegistryState(
      modified,
      snapshot.digest
    )).toBe(false);
  });

  it("rejects accessors without invoking them", () => {
    const { snapshot } = fixture();

    let invoked = false;

    const input = {
      digest: snapshot.digest,

      get state() {
        invoked = true;
        return snapshot.state;
      }
    };

    expect(verifyAuditKeyRegistryState(
      input,
      snapshot.digest
    )).toBe(false);

    expect(invoked).toBe(false);
  });

  it("rejects proxies without invoking traps", () => {
    const { snapshot } = fixture();

    let invoked = false;

    const input = new Proxy(snapshot, {
      ownKeys(target) {
        invoked = true;
        return Reflect.ownKeys(target);
      }
    });

    expect(verifyAuditKeyRegistryState(
      input,
      snapshot.digest
    )).toBe(false);

    expect(invoked).toBe(false);
  });
});
