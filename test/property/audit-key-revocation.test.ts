
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId
} from "../../src/validation/audit-key-registry";

import {
  captureAuditKeyRegistryState
} from "../../src/validation/audit-key-registry-state";

import {
  AUDIT_KEY_REVOCATION_SCHEMA,
  createAuditKeyRevocation,
  verifyAuditKeyRevocation,
  type AuditKeyRevocationStatement,
  type AuditRevocationReason
} from "../../src/validation/audit-key-revocation";

import {
  canonicalize,
  digest
} from "../../src/validation/canonical";

import {
  signAudit
} from "../../src/validation/signed-audit";

const authority = generateKeyPairSync("ed25519");
const target = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");

const registryId = "synthetic-audit-registry";
const effectiveAt = 5000;

function fixture() {
  const registry = new AuditKeyRegistry();

  const entry = registry.register({
    publicKey: target.publicKey,
    purpose: "LINEAGE",
    validFrom: 1000,
    validUntil: 10000
  });

  const snapshot =
    captureAuditKeyRegistryState(registry);

  const trust = {
    registryId,
    expectedRevision: 0,
    expectedDigest: snapshot.digest,
    authorityPublicKey: authority.publicKey,
    trustedAt: effectiveAt
  };

  const revocation = createAuditKeyRevocation(
    authority.privateKey,
    registryId,
    trust.expectedRevision,
    trust.expectedDigest,
    entry.keyId,
    effectiveAt,
    "KEY_COMPROMISE"
  );

  return {
    registry,
    entry,
    snapshot,
    trust,
    revocation
  };
}

function resign(
  statement: AuditKeyRevocationStatement
) {
  return {
    statement,
    authorityProof: signAudit(
      statement,
      authority.privateKey
    )
  };
}

describe("Revocation statement creation", () => {
  it("declares the revocation schema", () => {
    expect(AUDIT_KEY_REVOCATION_SCHEMA)
      .toBe("TMO_AUDIT_KEY_REVOCATION_V1");
  });

  it("creates an independently signed statement", () => {
    const { revocation } = fixture();

    expect(revocation.statement.schema)
      .toBe(AUDIT_KEY_REVOCATION_SCHEMA);

    expect(revocation.authorityProof.signature)
      .toBeTruthy();
  });

  it("binds the administrative identity", () => {
    const { revocation } = fixture();

    expect(revocation.statement.authorityKeyId)
      .toBe(deriveAuditKeyId(
        authority.publicKey
      ));
  });

  it("binds the target identity", () => {
    const { revocation, entry } = fixture();

    expect(revocation.statement.targetKeyId)
      .toBe(entry.keyId);
  });

  it("binds registry identity and revision", () => {
    const { revocation } = fixture();

    expect(revocation.statement.registryId)
      .toBe(registryId);

    expect(revocation.statement.expectedRevision)
      .toBe(0);
  });

  it("binds the current registry digest", () => {
    const { revocation, snapshot } = fixture();

    expect(revocation.statement.expectedDigest)
      .toBe(snapshot.digest);
  });

  it("binds the effective revocation time", () => {
    const { revocation } = fixture();

    expect(revocation.statement.effectiveAt)
      .toBe(effectiveAt);
  });

  it("supports all defined revocation reasons", () => {
    const { entry, snapshot } = fixture();

    const reasons: AuditRevocationReason[] = [
      "KEY_COMPROMISE",
      "AUTHORIZATION_WITHDRAWN",
      "POLICY_VIOLATION",
      "ADMINISTRATIVE_REVOCATION"
    ];

    for (const reason of reasons) {
      const revocation =
        createAuditKeyRevocation(
          authority.privateKey,
          registryId,
          0,
          snapshot.digest,
          entry.keyId,
          effectiveAt,
          reason
        );

      expect(revocation.statement.reason)
        .toBe(reason);
    }
  });

  it("creates immutable signed statements", () => {
    const { revocation } = fixture();

    expect(Object.isFrozen(revocation))
      .toBe(true);

    expect(Object.isFrozen(
      revocation.statement
    )).toBe(true);

    expect(Object.isFrozen(
      revocation.authorityProof
    )).toBe(true);
  });

  it("rejects public keys for signing", () => {
    const { entry, snapshot } = fixture();

    expect(() => createAuditKeyRevocation(
      authority.publicKey,
      registryId,
      0,
      snapshot.digest,
      entry.keyId,
      effectiveAt,
      "KEY_COMPROMISE"
    )).toThrow();
  });

  it("rejects unsupported signing algorithms", () => {
    const { entry, snapshot } = fixture();

    const ec = generateKeyPairSync("ec", {
      namedCurve: "prime256v1"
    });

    expect(() => createAuditKeyRevocation(
      ec.privateKey,
      registryId,
      0,
      snapshot.digest,
      entry.keyId,
      effectiveAt,
      "KEY_COMPROMISE"
    )).toThrow();
  });

  it("rejects administrative self-revocation", () => {
    const { snapshot } = fixture();

    expect(() => createAuditKeyRevocation(
      authority.privateKey,
      registryId,
      0,
      snapshot.digest,
      deriveAuditKeyId(authority.publicKey),
      effectiveAt,
      "KEY_COMPROMISE"
    )).toThrow();
  });
});

describe("Administrative authorization", () => {
  it("verifies an authorized revocation", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("VERIFIED");
  });

  it("derives a deterministic revocation identity", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const result = verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    );

    if (result.status !== "VERIFIED") {
      throw new Error(result.reason);
    }

    expect(result.revocationId)
      .toBe(digest(revocation.statement));
  });

  it("binds the proof to the exact statement", () => {
    const { revocation } = fixture();

    expect(revocation.authorityProof.payload)
      .toBe(canonicalize(
        revocation.statement
      ));
  });

  it("rejects an untrusted administrative key", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        authorityPublicKey: other.publicKey
      }
    ).status).toBe("REJECTED");
  });

  it("rejects a private key as a trust reference", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        authorityPublicKey:
          authority.privateKey
      }
    ).status).toBe("REJECTED");
  });

  it("rejects administrative and operational key reuse", () => {
    const {
      registry,
      entry,
      trust
    } = fixture();

    registry.register({
      publicKey: authority.publicKey,
      purpose: "CHECKPOINT",
      validFrom: 1000,
      validUntil: null
    });

    const snapshot =
      captureAuditKeyRegistryState(registry);

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        0,
        snapshot.digest,
        entry.keyId,
        effectiveAt,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedDigest: snapshot.digest
      }
    ).status).toBe("REJECTED");
  });

  it("requires no target private key for verification", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const transported = JSON.parse(
      JSON.stringify(revocation)
    );

    expect(verifyAuditKeyRevocation(
      transported,
      registry,
      trust
    ).status).toBe("VERIFIED");
  });

  it("does not mutate registry state during verification", () => {
    const {
      registry,
      revocation,
      trust,
      snapshot
    } = fixture();

    verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    );

    expect(captureAuditKeyRegistryState(
      registry
    )).toEqual(snapshot);
  });
});

describe("Registry trust binding", () => {
  it("rejects mismatched registry identities", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        registryId: "different-registry"
      }
    ).status).toBe("REJECTED");
  });

  it("rejects mismatched revisions", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedRevision: 1
      }
    ).status).toBe("REJECTED");
  });

  it("rejects mismatched trusted digests", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedDigest: "0".repeat(64)
      }
    ).status).toBe("REJECTED");
  });

  it("rejects mismatched trusted times", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        trustedAt: effectiveAt + 1
      }
    ).status).toBe("REJECTED");
  });

  it("rejects stale registry state", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    registry.register({
      publicKey: other.publicKey,
      purpose: "SNAPSHOT",
      validFrom: 1000,
      validUntil: null
    });

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects negative trusted revisions", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedRevision: -1
      }
    ).status).toBe("REJECTED");
  });

  it("rejects malformed registry identities", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        registryId: ""
      }
    ).status).toBe("REJECTED");
  });
});

describe("Revocation lifecycle restrictions", () => {
  it("authorizes revocation of active keys", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("VERIFIED");
  });

  it("authorizes revocation of retired keys", () => {
    const {
      registry,
      entry,
      trust
    } = fixture();

    registry.retire(entry.keyId, 4000);

    const snapshot =
      captureAuditKeyRegistryState(registry);

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        1,
        snapshot.digest,
        entry.keyId,
        effectiveAt,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedRevision: 1,
        expectedDigest: snapshot.digest
      }
    ).status).toBe("VERIFIED");
  });

  it("rejects unknown target identities", () => {
    const {
      registry,
      snapshot,
      trust
    } = fixture();

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        0,
        snapshot.digest,
        deriveAuditKeyId(other.publicKey),
        effectiveAt,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects already revoked targets", () => {
    const {
      registry,
      entry,
      trust
    } = fixture();

    registry.revoke(entry.keyId, 4000);

    const snapshot =
      captureAuditKeyRegistryState(registry);

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        1,
        snapshot.digest,
        entry.keyId,
        effectiveAt,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedRevision: 1,
        expectedDigest: snapshot.digest
      }
    ).status).toBe("REJECTED");
  });

  it("rejects revocation before authorization begins", () => {
    const {
      registry,
      entry,
      snapshot,
      trust
    } = fixture();

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        0,
        snapshot.digest,
        entry.keyId,
        999,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        trustedAt: 999
      }
    ).status).toBe("REJECTED");
  });

  it("rejects revocation preceding retirement", () => {
    const {
      registry,
      entry,
      trust
    } = fixture();

    registry.retire(entry.keyId, 6000);

    const snapshot =
      captureAuditKeyRegistryState(registry);

    const revocation =
      createAuditKeyRevocation(
        authority.privateKey,
        registryId,
        1,
        snapshot.digest,
        entry.keyId,
        effectiveAt,
        "KEY_COMPROMISE"
      );

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      {
        ...trust,
        expectedRevision: 1,
        expectedDigest: snapshot.digest
      }
    ).status).toBe("REJECTED");
  });

  it("rejects replay after revocation is applied", () => {
    const {
      registry,
      entry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("VERIFIED");

    expect(registry.revoke(
      entry.keyId,
      effectiveAt
    )).toBe(true);

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("preserves conservative historical revocation", () => {
    const {
      registry,
      entry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    ).status).toBe("VERIFIED");

    registry.revoke(
      entry.keyId,
      effectiveAt
    );

    expect(registry.resolveHistorical(
      entry.keyId,
      "LINEAGE",
      2000
    ).status).toBe("DENIED");
  });
});

describe("Revocation tamper detection", () => {
  it("rejects modified signatures", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = {
      ...revocation,
      authorityProof: {
        ...revocation.authorityProof,
        signature:
          Buffer.alloc(64).toString("base64")
      }
    };

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects modified revocation reasons", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = {
      ...revocation,
      statement: {
        ...revocation.statement,
        reason: "POLICY_VIOLATION"
      }
    };

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects substituted target identities", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = {
      ...revocation,
      statement: {
        ...revocation.statement,
        targetKeyId:
          deriveAuditKeyId(other.publicKey)
      }
    };

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects signatures from unauthorized keys", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = {
      ...revocation,
      authorityProof: signAudit(
        revocation.statement,
        other.privateKey
      )
    };

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects valid signatures over different statements", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = {
      ...revocation,
      authorityProof: signAudit(
        {
          ...revocation.statement,
          reason: "POLICY_VIOLATION"
        },
        authority.privateKey
      )
    };

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects signed statements for other registries", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const invalid = resign({
      ...revocation.statement,
      registryId: "different-registry"
    });

    expect(verifyAuditKeyRevocation(
      invalid,
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects unsupported schemas", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const statement = {
      ...revocation.statement,
      schema: "UNSUPPORTED"
    };

    expect(verifyAuditKeyRevocation(
      {
        statement,
        authorityProof: signAudit(
          statement,
          authority.privateKey
        )
      },
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects unsupported signed reasons", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const statement = {
      ...revocation.statement,
      reason: "UNSUPPORTED"
    };

    expect(verifyAuditKeyRevocation(
      {
        statement,
        authorityProof: signAudit(
          statement,
          authority.privateKey
        )
      },
      registry,
      trust
    ).status).toBe("REJECTED");
  });
});

describe("Revocation input boundary", () => {
  it("rejects malformed envelopes", () => {
    const { registry, trust } = fixture();

    for (const input of [
      null,
      {},
      [],
      42,
      "invalid"
    ]) {
      expect(verifyAuditKeyRevocation(
        input,
        registry,
        trust
      ).status).toBe("REJECTED");
    }
  });

  it("rejects unexpected envelope fields", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      {
        ...revocation,
        unexpected: true
      },
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects oversized input", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    expect(verifyAuditKeyRevocation(
      {
        ...revocation,
        authorityProof: {
          ...revocation.authorityProof,
          payload: "A".repeat(1100000)
        }
      },
      registry,
      trust
    ).status).toBe("REJECTED");
  });

  it("rejects accessors without invocation", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    let invoked = false;

    const input = {
      authorityProof:
        revocation.authorityProof,

      get statement() {
        invoked = true;
        return revocation.statement;
      }
    };

    expect(verifyAuditKeyRevocation(
      input,
      registry,
      trust
    ).status).toBe("REJECTED");

    expect(invoked).toBe(false);
  });

  it("rejects proxies without invoking traps", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    let invoked = false;

    const input = new Proxy(revocation, {
      ownKeys(value) {
        invoked = true;
        return Reflect.ownKeys(value);
      }
    });

    expect(verifyAuditKeyRevocation(
      input,
      registry,
      trust
    ).status).toBe("REJECTED");

    expect(invoked).toBe(false);
  });

  it("preserves registry state after rejected verification", () => {
    const {
      registry,
      trust,
      snapshot
    } = fixture();

    verifyAuditKeyRevocation(
      null,
      registry,
      trust
    );

    expect(captureAuditKeyRegistryState(
      registry
    )).toEqual(snapshot);
  });

  it("permits repeated verification before state mutation", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    for (let i = 0; i < 3; i++) {
      expect(verifyAuditKeyRevocation(
        revocation,
        registry,
        trust
      ).status).toBe("VERIFIED");
    }
  });

  it("returns immutable verified statements", () => {
    const {
      registry,
      revocation,
      trust
    } = fixture();

    const result = verifyAuditKeyRevocation(
      revocation,
      registry,
      trust
    );

    expect(Object.isFrozen(result))
      .toBe(true);

    if (result.status !== "VERIFIED") {
      throw new Error(result.reason);
    }

    expect(Object.isFrozen(result.statement))
      .toBe(true);
  });
});
