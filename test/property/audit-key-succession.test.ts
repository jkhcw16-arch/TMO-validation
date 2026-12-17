
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId,
  type AuditKeyPurpose
} from "../../src/validation/audit-key-registry";

import {
  createAuditKeyRotation
} from "../../src/validation/audit-key-rotation";

import {
  digest
} from "../../src/validation/canonical";

import {
  signAudit
} from "../../src/validation/signed-audit";

const predecessor = generateKeyPairSync("ed25519");
const successor = generateKeyPairSync("ed25519");
const alternate = generateKeyPairSync("ed25519");
const unauthorized = generateKeyPairSync("ed25519");

const effectiveAt = 3000;
const validUntil = 9000;

function fixture(
  purpose: AuditKeyPurpose = "LINEAGE"
) {
  const registry = new AuditKeyRegistry();

  const entry = registry.register({
    publicKey: predecessor.publicKey,
    purpose,
    validFrom: 1000,
    validUntil: 5000
  });

  const rotation = createAuditKeyRotation(
    predecessor.privateKey,
    successor.privateKey,
    purpose,
    effectiveAt,
    validUntil
  );

  return {
    registry,
    rotation,
    predecessorId: entry.keyId,
    successorId: deriveAuditKeyId(
      successor.publicKey
    )
  };
}

function registryState(
  registry: AuditKeyRegistry
) {
  return registry.list().map(entry => ({
    ...entry,
    publicKey: entry.publicKey.export({
      type: "spki",
      format: "der"
    }).toString("base64")
  }));
}

describe("Atomic audit key succession", () => {
  it("commits an authenticated rotation", () => {
    const { registry, rotation } = fixture();

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("COMMITTED");
  });

  it("retires the predecessor", () => {
    const {
      registry,
      rotation,
      predecessorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    const entry = registry.get(predecessorId);

    expect(entry?.status).toBe("RETIRED");
    expect(entry?.retiredAt).toBe(effectiveAt);
  });

  it("activates the successor", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    const entry = registry.get(successorId);

    expect(entry?.status).toBe("ACTIVE");
    expect(entry?.validFrom).toBe(effectiveAt);
    expect(entry?.validUntil).toBe(validUntil);
    expect(entry?.retiredAt).toBeNull();
    expect(entry?.revokedAt).toBeNull();
  });

  it("preserves both key identities", () => {
    const {
      registry,
      rotation,
      predecessorId,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.list()).toHaveLength(2);

    expect(registry.get(predecessorId)?.keyId)
      .toBe(predecessorId);

    expect(registry.get(successorId)?.keyId)
      .toBe(successorId);
  });

  it("returns the authenticated rotation identity", () => {
    const { registry, rotation } = fixture();

    const result = registry.rotate(
      rotation,
      effectiveAt
    );

    expect(result.status).toBe("COMMITTED");

    if (result.status === "COMMITTED") {
      expect(result.rotationId)
        .toBe(digest(rotation.statement));
    }
  });

  it("returns immutable transition metadata", () => {
    const { registry, rotation } = fixture();

    const result = registry.rotate(
      rotation,
      effectiveAt
    );

    expect(Object.isFrozen(result)).toBe(true);

    if (result.status === "COMMITTED") {
      expect(Object.isFrozen(result.statement))
        .toBe(true);

      expect(Object.isFrozen(result.predecessor))
        .toBe(true);

      expect(Object.isFrozen(result.successor))
        .toBe(true);
    }
  });

  it("commits serialized rotation records", () => {
    const { registry, rotation } = fixture();

    const transported = JSON.parse(
      JSON.stringify(rotation)
    );

    expect(registry.rotate(
      transported,
      effectiveAt
    ).status).toBe("COMMITTED");
  });

  it("preserves snapshot key purpose", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture("SNAPSHOT");

    registry.rotate(rotation, effectiveAt);

    expect(registry.get(successorId)?.purpose)
      .toBe("SNAPSHOT");
  });

  it("preserves checkpoint key purpose", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture("CHECKPOINT");

    registry.rotate(rotation, effectiveAt);

    expect(registry.get(successorId)?.purpose)
      .toBe("CHECKPOINT");
  });
});

describe("Historical authorization continuity", () => {
  it("preserves predecessor historical authorization", () => {
    const {
      registry,
      rotation,
      predecessorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveHistorical(
      predecessorId,
      "LINEAGE",
      effectiveAt - 1
    ).status).toBe("AUTHORIZED");
  });

  it("denies predecessor authorization at rotation", () => {
    const {
      registry,
      rotation,
      predecessorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveHistorical(
      predecessorId,
      "LINEAGE",
      effectiveAt
    ).status).toBe("DENIED");
  });

  it("denies new predecessor signing", () => {
    const {
      registry,
      rotation,
      predecessorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveForSigning(
      predecessorId,
      "LINEAGE",
      effectiveAt - 1
    ).status).toBe("DENIED");
  });

  it("denies premature successor authorization", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveHistorical(
      successorId,
      "LINEAGE",
      effectiveAt - 1
    ).status).toBe("DENIED");
  });

  it("authorizes the successor at rotation", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveForSigning(
      successorId,
      "LINEAGE",
      effectiveAt
    ).status).toBe("AUTHORIZED");
  });

  it("enforces successor expiration", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveForSigning(
      successorId,
      "LINEAGE",
      validUntil
    ).status).toBe("DENIED");
  });

  it("enforces successor purpose restrictions", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    expect(registry.resolveForSigning(
      successorId,
      "SNAPSHOT",
      effectiveAt
    ).status).toBe("DENIED");
  });

  it("enforces conservative successor revocation", () => {
    const {
      registry,
      rotation,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);
    registry.revoke(successorId, 4000);

    expect(registry.resolveHistorical(
      successorId,
      "LINEAGE",
      3500
    ).status).toBe("DENIED");
  });
});

describe("Replay and competing succession", () => {
  it("rejects a previously committed rotation", () => {
    const { registry, rotation } = fixture();

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("COMMITTED");

    const before = registryState(registry);

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("rejects a competing successor", () => {
    const { registry, rotation } = fixture();

    const competing = createAuditKeyRotation(
      predecessor.privateKey,
      alternate.privateKey,
      "LINEAGE",
      effectiveAt,
      validUntil
    );

    registry.rotate(rotation, effectiveAt);

    const before = registryState(registry);

    expect(registry.rotate(
      competing,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);

    expect(registry.get(
      deriveAuditKeyId(alternate.publicKey)
    )).toBeNull();
  });

  it("supports successive authorized rotations", () => {
    const {
      registry,
      rotation,
      predecessorId,
      successorId
    } = fixture();

    registry.rotate(rotation, effectiveAt);

    const second = createAuditKeyRotation(
      successor.privateKey,
      alternate.privateKey,
      "LINEAGE",
      6000,
      12000
    );

    expect(registry.rotate(
      second,
      6000
    ).status).toBe("COMMITTED");

    expect(registry.list()).toHaveLength(3);

    expect(registry.get(predecessorId)?.status)
      .toBe("RETIRED");

    expect(registry.get(successorId)?.status)
      .toBe("RETIRED");

    expect(registry.get(
      deriveAuditKeyId(alternate.publicKey)
    )?.status).toBe("ACTIVE");
  });

  it("rejects rotation back to a retired identity", () => {
    const { registry, rotation } = fixture();

    registry.rotate(rotation, effectiveAt);

    const reverse = createAuditKeyRotation(
      successor.privateKey,
      predecessor.privateKey,
      "LINEAGE",
      6000,
      12000
    );

    expect(registry.rotate(
      reverse,
      6000
    ).status).toBe("REJECTED");
  });

  it("rejects a revoked predecessor", () => {
    const {
      registry,
      rotation,
      predecessorId
    } = fixture();

    registry.revoke(predecessorId, 2000);

    const before = registryState(registry);

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("rejects an existing successor", () => {
    const { registry, rotation } = fixture();

    registry.register({
      publicKey: successor.publicKey,
      purpose: "LINEAGE",
      validFrom: 1000,
      validUntil
    });

    const before = registryState(registry);

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });
});

describe("Failed transition state preservation", () => {
  it("preserves state after invalid predecessor proof", () => {
    const { registry, rotation } = fixture();

    const before = registryState(registry);

    const invalid = {
      ...rotation,
      predecessorProof: signAudit(
        rotation.statement,
        unauthorized.privateKey
      )
    };

    expect(registry.rotate(
      invalid,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("preserves state after invalid successor proof", () => {
    const { registry, rotation } = fixture();

    const before = registryState(registry);

    const invalid = {
      ...rotation,
      successorProof: signAudit(
        rotation.statement,
        unauthorized.privateKey
      )
    };

    expect(registry.rotate(
      invalid,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("preserves state after statement tampering", () => {
    const { registry, rotation } = fixture();

    const before = registryState(registry);

    const invalid = {
      ...rotation,
      statement: {
        ...rotation.statement,
        validUntil: validUntil + 1000
      }
    };

    expect(registry.rotate(
      invalid,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("preserves state after time mismatch", () => {
    const { registry, rotation } = fixture();

    const before = registryState(registry);

    expect(registry.rotate(
      rotation,
      effectiveAt + 1
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("preserves state after malformed input", () => {
    const { registry } = fixture();

    const before = registryState(registry);

    for (const input of [null, {}, [], 42]) {
      expect(registry.rotate(
        input,
        effectiveAt
      ).status).toBe("REJECTED");

      expect(registryState(registry))
        .toEqual(before);
    }
  });

  it("preserves state after resource limit rejection", () => {
    const { registry, rotation } = fixture();

    const before = registryState(registry);

    const invalid = {
      ...rotation,
      statement: {
        ...rotation.statement,
        successorPublicKey: "A".repeat(1100000)
      }
    };

    expect(registry.rotate(
      invalid,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registryState(registry))
      .toEqual(before);
  });

  it("permits a valid retry after rejection", () => {
    const { registry, rotation } = fixture();

    expect(registry.rotate(
      null,
      effectiveAt
    ).status).toBe("REJECTED");

    expect(registry.rotate(
      rotation,
      effectiveAt
    ).status).toBe("COMMITTED");

    expect(registry.list()).toHaveLength(2);
  });
});
