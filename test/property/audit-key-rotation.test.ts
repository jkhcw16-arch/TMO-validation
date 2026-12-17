
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId,
  type AuditKeyPurpose
} from "../../src/validation/audit-key-registry";

import {
  AUDIT_KEY_ROTATION_SCHEMA,
  createAuditKeyRotation,
  verifyAuditKeyRotation
} from "../../src/validation/audit-key-rotation";

import {
  canonicalize,
  digest
} from "../../src/validation/canonical";

import {
  signAudit
} from "../../src/validation/signed-audit";

const predecessor = generateKeyPairSync("ed25519");
const successor = generateKeyPairSync("ed25519");
const unauthorized = generateKeyPairSync("ed25519");

const ec = generateKeyPairSync("ec", {
  namedCurve: "prime256v1"
});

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

  const verify = (
    input: unknown = rotation,
    at: number = effectiveAt
  ) => verifyAuditKeyRotation(
    input,
    registry,
    at
  );

  return {
    registry,
    entry,
    rotation,
    verify
  };
}

describe("Audit key rotation creation", () => {
  it("declares the rotation schema", () => {
    expect(AUDIT_KEY_ROTATION_SCHEMA)
      .toBe("TMO_AUDIT_KEY_ROTATION_V1");
  });

  it("binds predecessor identity", () => {
    const { rotation } = fixture();

    expect(rotation.statement.predecessorKeyId)
      .toBe(deriveAuditKeyId(
        predecessor.publicKey
      ));
  });

  it("binds successor identity", () => {
    const { rotation } = fixture();

    expect(rotation.statement.successorKeyId)
      .toBe(deriveAuditKeyId(
        successor.publicKey
      ));
  });

  it("binds successor public key encoding", () => {
    const { rotation } = fixture();

    expect(rotation.statement.successorPublicKey)
      .toBe(successor.publicKey.export({
        type: "spki",
        format: "der"
      }).toString("base64"));
  });

  it("binds identical signed statements", () => {
    const { rotation } = fixture();

    expect(rotation.predecessorProof.payload)
      .toBe(canonicalize(rotation.statement));

    expect(rotation.successorProof.payload)
      .toBe(canonicalize(rotation.statement));
  });

  it("rejects self-rotation", () => {
    expect(() => createAuditKeyRotation(
      predecessor.privateKey,
      predecessor.privateKey,
      "LINEAGE",
      effectiveAt,
      validUntil
    )).toThrow();
  });

  it("rejects public predecessor keys", () => {
    expect(() => createAuditKeyRotation(
      predecessor.publicKey,
      successor.privateKey,
      "LINEAGE",
      effectiveAt,
      validUntil
    )).toThrow();
  });

  it("rejects public successor keys", () => {
    expect(() => createAuditKeyRotation(
      predecessor.privateKey,
      successor.publicKey,
      "LINEAGE",
      effectiveAt,
      validUntil
    )).toThrow();
  });

  it("rejects unsupported algorithms", () => {
    expect(() => createAuditKeyRotation(
      ec.privateKey,
      successor.privateKey,
      "LINEAGE",
      effectiveAt,
      validUntil
    )).toThrow();
  });

  it("rejects invalid authorization periods", () => {
    expect(() => createAuditKeyRotation(
      predecessor.privateKey,
      successor.privateKey,
      "LINEAGE",
      effectiveAt,
      effectiveAt
    )).toThrow();
  });
});

describe("Audit key rotation verification", () => {
  it("verifies authorized dual signatures", () => {
    const { verify } = fixture();

    expect(verify().status).toBe("VERIFIED");
  });

  it("derives a deterministic rotation identity", () => {
    const { rotation, verify } = fixture();

    const result = verify();

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      expect(result.rotationId)
        .toBe(digest(rotation.statement));
    }
  });

  it("verifies transported rotation records", () => {
    const { rotation, verify } = fixture();

    const transported = JSON.parse(
      JSON.stringify(rotation)
    );

    expect(verify(transported).status)
      .toBe("VERIFIED");
  });

  it("preserves snapshot key purpose", () => {
    const { verify } = fixture("SNAPSHOT");

    const result = verify();

    expect(result.status).toBe("VERIFIED");

    if (result.status === "VERIFIED") {
      expect(result.statement.purpose)
        .toBe("SNAPSHOT");
    }
  });

  it("preserves checkpoint key purpose", () => {
    const { verify } = fixture("CHECKPOINT");

    expect(verify().status).toBe("VERIFIED");
  });

  it("permits open-ended successor authorization", () => {
    const { registry } = fixture();

    const rotation = createAuditKeyRotation(
      predecessor.privateKey,
      successor.privateKey,
      "LINEAGE",
      effectiveAt,
      null
    );

    expect(verifyAuditKeyRotation(
      rotation,
      registry,
      effectiveAt
    ).status).toBe("VERIFIED");
  });

  it("returns immutable verification results", () => {
    const { verify } = fixture();

    const result = verify();

    expect(Object.isFrozen(result)).toBe(true);

    if (result.status === "VERIFIED") {
      expect(Object.isFrozen(result.statement))
        .toBe(true);
    }
  });

  it("does not mutate the registry", () => {
    const { registry, entry, rotation, verify } =
      fixture();

    expect(verify().status).toBe("VERIFIED");

    expect(registry.list()).toHaveLength(1);

    expect(registry.get(entry.keyId)?.status)
      .toBe("ACTIVE");

    expect(registry.get(
      rotation.statement.successorKeyId
    )).toBeNull();
  });
});

describe("Rotation lifecycle restrictions", () => {
  it("rejects unknown predecessors", () => {
    const { rotation } = fixture();

    expect(verifyAuditKeyRotation(
      rotation,
      new AuditKeyRegistry(),
      effectiveAt
    ).status).toBe("REJECTED");
  });

  it("rejects retired predecessors", () => {
    const { registry, entry, verify } = fixture();

    registry.retire(entry.keyId, 2000);

    expect(verify().status).toBe("REJECTED");
  });

  it("rejects revoked predecessors", () => {
    const { registry, entry, verify } = fixture();

    registry.revoke(entry.keyId, 2000);

    expect(verify().status).toBe("REJECTED");
  });

  it("rejects expired predecessors", () => {
    const { registry } = fixture();

    const rotation = createAuditKeyRotation(
      predecessor.privateKey,
      successor.privateKey,
      "LINEAGE",
      5000,
      validUntil
    );

    expect(verifyAuditKeyRotation(
      rotation,
      registry,
      5000
    ).status).toBe("REJECTED");
  });

  it("rejects premature predecessor authorization", () => {
    const { registry } = fixture();

    const rotation = createAuditKeyRotation(
      predecessor.privateKey,
      successor.privateKey,
      "LINEAGE",
      999,
      validUntil
    );

    expect(verifyAuditKeyRotation(
      rotation,
      registry,
      999
    ).status).toBe("REJECTED");
  });

  it("rejects cross-purpose rotation", () => {
    const { registry } = fixture();

    const rotation = createAuditKeyRotation(
      predecessor.privateKey,
      successor.privateKey,
      "SNAPSHOT",
      effectiveAt,
      validUntil
    );

    expect(verifyAuditKeyRotation(
      rotation,
      registry,
      effectiveAt
    ).status).toBe("REJECTED");
  });

  it("rejects registered successor identities", () => {
    const { registry, verify } = fixture();

    registry.register({
      publicKey: successor.publicKey,
      purpose: "LINEAGE",
      validFrom: effectiveAt,
      validUntil
    });

    expect(verify().status).toBe("REJECTED");
  });

  it("rejects revoked successor identities", () => {
    const { registry, verify } = fixture();

    const entry = registry.register({
      publicKey: successor.publicKey,
      purpose: "LINEAGE",
      validFrom: 1000,
      validUntil
    });

    registry.revoke(entry.keyId, 2000);

    expect(verify().status).toBe("REJECTED");
  });

  it("rejects mismatched trusted time", () => {
    const { rotation, verify } = fixture();

    expect(verify(rotation, effectiveAt - 1).status)
      .toBe("REJECTED");

    expect(verify(rotation, effectiveAt + 1).status)
      .toBe("REJECTED");
  });

  it("rejects invalid trusted timestamps", () => {
    const { rotation, verify } = fixture();

    for (const time of [-1, NaN, Infinity, 1.5]) {
      expect(verify(rotation, time).status)
        .toBe("REJECTED");
    }
  });
});

describe("Rotation tamper detection", () => {
  it("rejects unauthorized predecessor signatures", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      predecessorProof: signAudit(
        rotation.statement,
        unauthorized.privateKey
      )
    }).status).toBe("REJECTED");
  });

  it("rejects unauthorized successor signatures", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      successorProof: signAudit(
        rotation.statement,
        unauthorized.privateKey
      )
    }).status).toBe("REJECTED");
  });

  it("rejects swapped signatures", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      predecessorProof: rotation.successorProof,
      successorProof: rotation.predecessorProof
    }).status).toBe("REJECTED");
  });

  it("rejects successor key substitution", () => {
    const { rotation, verify } = fixture();

    const statement = {
      ...rotation.statement,
      successorPublicKey:
        unauthorized.publicKey.export({
          type: "spki",
          format: "der"
        }).toString("base64")
    };

    expect(verify({
      statement,
      predecessorProof: signAudit(
        statement,
        predecessor.privateKey
      ),
      successorProof: signAudit(
        statement,
        unauthorized.privateKey
      )
    }).status).toBe("REJECTED");
  });

  it("rejects modified successor identities", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      statement: {
        ...rotation.statement,
        successorKeyId: "0".repeat(64)
      }
    }).status).toBe("REJECTED");
  });

  it("rejects modified authorization periods", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      statement: {
        ...rotation.statement,
        validUntil: validUntil + 1000
      }
    }).status).toBe("REJECTED");
  });

  it("rejects mismatched signed statements", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      successorProof: signAudit(
        {
          ...rotation.statement,
          validUntil: validUntil + 1
        },
        successor.privateKey
      )
    }).status).toBe("REJECTED");
  });

  it("rejects corrupted predecessor signatures", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      predecessorProof: {
        ...rotation.predecessorProof,
        signature: Buffer.alloc(64).toString("base64")
      }
    }).status).toBe("REJECTED");
  });

  it("rejects corrupted successor signatures", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      successorProof: {
        ...rotation.successorProof,
        signature: Buffer.alloc(64).toString("base64")
      }
    }).status).toBe("REJECTED");
  });

  it("rejects noncanonical public key encoding", () => {
    const { rotation, verify } = fixture();

    const statement = {
      ...rotation.statement,
      successorPublicKey:
        rotation.statement.successorPublicKey + "\n"
    };

    expect(verify({
      statement,
      predecessorProof: signAudit(
        statement,
        predecessor.privateKey
      ),
      successorProof: signAudit(
        statement,
        successor.privateKey
      )
    }).status).toBe("REJECTED");
  });
});

describe("Rotation input boundary", () => {
  it("rejects malformed envelopes", () => {
    const { verify } = fixture();

    for (const input of [null, [], {}, 42, "invalid"]) {
      expect(verify(input).status).toBe("REJECTED");
    }
  });

  it("rejects extra envelope fields", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      unexpected: true
    }).status).toBe("REJECTED");
  });

  it("rejects missing signature proofs", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      statement: rotation.statement,
      predecessorProof: rotation.predecessorProof
    }).status).toBe("REJECTED");
  });

  it("rejects unsupported rotation schemas", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      statement: {
        ...rotation.statement,
        schema: "UNSUPPORTED"
      }
    }).status).toBe("REJECTED");
  });

  it("rejects oversized rotation records", () => {
    const { rotation, verify } = fixture();

    expect(verify({
      ...rotation,
      statement: {
        ...rotation.statement,
        successorPublicKey: "A".repeat(1100000)
      }
    }).status).toBe("REJECTED");
  });

  it("rejects accessors without invoking them", () => {
    const { rotation, verify } = fixture();

    let invoked = false;

    const input = {
      ...rotation,

      get statement() {
        invoked = true;
        return rotation.statement;
      }
    };

    expect(verify(input).status).toBe("REJECTED");
    expect(invoked).toBe(false);
  });

  it("rejects proxies without invoking traps", () => {
    const { rotation, verify } = fixture();

    let invoked = false;

    const input = new Proxy(rotation, {
      ownKeys(target) {
        invoked = true;
        return Reflect.ownKeys(target);
      }
    });

    expect(verify(input).status).toBe("REJECTED");
    expect(invoked).toBe(false);
  });

  it("documents verification without replay consumption", () => {
    const { verify } = fixture();

    expect(verify().status).toBe("VERIFIED");
    expect(verify().status).toBe("VERIFIED");
  });
});
