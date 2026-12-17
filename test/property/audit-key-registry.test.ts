
import { describe, expect, it } from "vitest";
import {
  createPublicKey,
  generateKeyPairSync
} from "node:crypto";

import {
  AUDIT_KEY_REGISTRY_VERSION,
  AuditKeyRegistry,
  deriveAuditKeyId,
  type AuditKeyPurpose
} from "../../src/validation/audit-key-registry";

const signer = generateKeyPairSync("ed25519");
const alternate = generateKeyPairSync("ed25519");
const ec = generateKeyPairSync("ec", {
  namedCurve: "prime256v1"
});

const start = 1000;
const end = 5000;

function fixture(
  purpose: AuditKeyPurpose = "LINEAGE",
  validUntil: number | null = end
) {
  const registry = new AuditKeyRegistry();

  const entry = registry.register({
    publicKey: signer.publicKey,
    purpose,
    validFrom: start,
    validUntil
  });

  return {
    registry,
    entry,
    keyId: entry.keyId
  };
}

describe("Audit key identity", () => {
  it("declares registry version", () => {
    expect(AUDIT_KEY_REGISTRY_VERSION)
      .toBe("1.0.0");
  });

  it("derives a SHA-256 key identity", () => {
    expect(deriveAuditKeyId(signer.publicKey))
      .toMatch(/^[a-f0-9]{64}$/);
  });

  it("derives deterministic identities", () => {
    expect(deriveAuditKeyId(signer.publicKey))
      .toBe(deriveAuditKeyId(signer.publicKey));
  });

  it("distinguishes different public keys", () => {
    expect(deriveAuditKeyId(signer.publicKey))
      .not.toBe(
        deriveAuditKeyId(alternate.publicKey)
      );
  });

  it("preserves identity after serialization", () => {
    const restored = createPublicKey({
      key: signer.publicKey.export({
        type: "spki",
        format: "der"
      }),
      type: "spki",
      format: "der"
    });

    expect(deriveAuditKeyId(restored))
      .toBe(deriveAuditKeyId(signer.publicKey));
  });

  it("rejects private keys", () => {
    expect(() =>
      deriveAuditKeyId(signer.privateKey)
    ).toThrow();
  });

  it("rejects unsupported algorithms", () => {
    expect(() =>
      deriveAuditKeyId(ec.publicKey)
    ).toThrow();
  });
});

describe("Audit key registration", () => {
  it("registers an active public key", () => {
    const { entry } = fixture();

    expect(entry.status).toBe("ACTIVE");
    expect(entry.purpose).toBe("LINEAGE");
    expect(entry.publicKey.type).toBe("public");
    expect(entry.validFrom).toBe(start);
    expect(entry.validUntil).toBe(end);
    expect(entry.retiredAt).toBeNull();
    expect(entry.revokedAt).toBeNull();
  });

  it("rejects duplicate registration", () => {
    const { registry } = fixture();

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "LINEAGE",
      validFrom: start,
      validUntil: end
    })).toThrow();
  });

  it("rejects cross-purpose key reuse", () => {
    const { registry } = fixture();

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "SNAPSHOT",
      validFrom: start,
      validUntil: end
    })).toThrow();
  });

  it("rejects unsupported purposes", () => {
    expect(() =>
      fixture("UNKNOWN" as AuditKeyPurpose)
    ).toThrow();
  });

  it("rejects negative start times", () => {
    const registry = new AuditKeyRegistry();

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "LINEAGE",
      validFrom: -1,
      validUntil: end
    })).toThrow();
  });

  it("rejects fractional start times", () => {
    const registry = new AuditKeyRegistry();

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "LINEAGE",
      validFrom: 1.5,
      validUntil: end
    })).toThrow();
  });

  it("rejects nonfinite start times", () => {
    const registry = new AuditKeyRegistry();

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "LINEAGE",
      validFrom: Infinity,
      validUntil: end
    })).toThrow();
  });

  it("rejects empty authorization periods", () => {
    expect(() => fixture("LINEAGE", start))
      .toThrow();
  });

  it("rejects reversed authorization periods", () => {
    expect(() => fixture("LINEAGE", start - 1))
      .toThrow();
  });

  it("permits open-ended authorization", () => {
    const { registry, keyId } =
      fixture("LINEAGE", null);

    expect(registry.resolveForSigning(
      keyId,
      "LINEAGE",
      Number.MAX_SAFE_INTEGER
    ).status).toBe("AUTHORIZED");
  });
});

describe("Audit key authorization", () => {
  it("authorizes active keys", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveForSigning(
      keyId, "LINEAGE", 2000
    ).status).toBe("AUTHORIZED");
  });

  it("includes the authorization start", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", start
    ).status).toBe("AUTHORIZED");
  });

  it("denies authorization before start", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", start - 1
    ).status).toBe("DENIED");
  });

  it("authorizes immediately before expiration", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", end - 1
    ).status).toBe("AUTHORIZED");
  });

  it("excludes the authorization end", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", end
    ).status).toBe("DENIED");
  });

  it("denies expired signing authorization", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveForSigning(
      keyId, "LINEAGE", end + 1
    ).status).toBe("DENIED");
  });

  it("denies incorrect key purposes", () => {
    const { registry, keyId } = fixture();

    expect(registry.resolveHistorical(
      keyId, "SNAPSHOT", 2000
    ).status).toBe("DENIED");
  });

  it("authorizes snapshot keys for snapshots", () => {
    const { registry, keyId } =
      fixture("SNAPSHOT");

    expect(registry.resolveForSigning(
      keyId, "SNAPSHOT", 2000
    ).status).toBe("AUTHORIZED");
  });

  it("authorizes checkpoint keys for checkpoints", () => {
    const { registry, keyId } =
      fixture("CHECKPOINT");

    expect(registry.resolveForSigning(
      keyId, "CHECKPOINT", 2000
    ).status).toBe("AUTHORIZED");
  });

  it("denies unknown identities", () => {
    const { registry } = fixture();

    expect(registry.resolveHistorical(
      deriveAuditKeyId(alternate.publicKey),
      "LINEAGE",
      2000
    ).status).toBe("DENIED");
  });

  it("denies malformed identities", () => {
    const { registry } = fixture();

    expect(registry.resolveHistorical(
      "invalid", "LINEAGE", 2000
    ).status).toBe("DENIED");
  });

  it("denies invalid resolution times", () => {
    const { registry, keyId } = fixture();

    for (const time of [
      -1,
      NaN,
      Infinity,
      1.5,
      Number.MAX_SAFE_INTEGER + 1
    ]) {
      expect(registry.resolveHistorical(
        keyId, "LINEAGE", time
      ).status).toBe("DENIED");
    }
  });
});

describe("Audit key retirement", () => {
  it("retires active keys", () => {
    const { registry, keyId } = fixture();

    expect(registry.retire(keyId, 3000))
      .toBe(true);

    expect(registry.get(keyId)?.status)
      .toBe("RETIRED");

    expect(registry.get(keyId)?.retiredAt)
      .toBe(3000);
  });

  it("preserves historical authorization", () => {
    const { registry, keyId } = fixture();

    registry.retire(keyId, 3000);

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", 2999
    ).status).toBe("AUTHORIZED");
  });

  it("denies historical use at retirement", () => {
    const { registry, keyId } = fixture();

    registry.retire(keyId, 3000);

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", 3000
    ).status).toBe("DENIED");
  });

  it("denies signing with retired keys", () => {
    const { registry, keyId } = fixture();

    registry.retire(keyId, 3000);

    expect(registry.resolveForSigning(
      keyId, "LINEAGE", 2000
    ).status).toBe("DENIED");
  });

  it("rejects repeated retirement", () => {
    const { registry, keyId } = fixture();

    expect(registry.retire(keyId, 3000))
      .toBe(true);

    expect(registry.retire(keyId, 4000))
      .toBe(false);
  });

  it("rejects retirement before authorization", () => {
    const { registry, keyId } = fixture();

    expect(registry.retire(keyId, start - 1))
      .toBe(false);

    expect(registry.get(keyId)?.status)
      .toBe("ACTIVE");
  });

  it("rejects retirement of unknown keys", () => {
    const { registry } = fixture();

    expect(registry.retire(
      deriveAuditKeyId(alternate.publicKey),
      3000
    )).toBe(false);
  });
});

describe("Audit key revocation", () => {
  it("revokes active keys", () => {
    const { registry, keyId } = fixture();

    expect(registry.revoke(keyId, 3000))
      .toBe(true);

    expect(registry.get(keyId)?.status)
      .toBe("REVOKED");

    expect(registry.get(keyId)?.revokedAt)
      .toBe(3000);
  });

  it("denies signing after revocation", () => {
    const { registry, keyId } = fixture();

    registry.revoke(keyId, 3000);

    expect(registry.resolveForSigning(
      keyId, "LINEAGE", 4000
    ).status).toBe("DENIED");
  });

  it("conservatively denies historical use", () => {
    const { registry, keyId } = fixture();

    registry.revoke(keyId, 3000);

    expect(registry.resolveHistorical(
      keyId, "LINEAGE", 2000
    ).status).toBe("DENIED");
  });

  it("permits revocation of retired keys", () => {
    const { registry, keyId } = fixture();

    registry.retire(keyId, 3000);

    expect(registry.revoke(keyId, 4000))
      .toBe(true);

    expect(registry.get(keyId)?.status)
      .toBe("REVOKED");

    expect(registry.get(keyId)?.retiredAt)
      .toBe(3000);
  });

  it("rejects revocation before retirement", () => {
    const { registry, keyId } = fixture();

    registry.retire(keyId, 3000);

    expect(registry.revoke(keyId, 2999))
      .toBe(false);
  });

  it("rejects repeated revocation", () => {
    const { registry, keyId } = fixture();

    expect(registry.revoke(keyId, 3000))
      .toBe(true);

    expect(registry.revoke(keyId, 4000))
      .toBe(false);
  });

  it("rejects retirement after revocation", () => {
    const { registry, keyId } = fixture();

    registry.revoke(keyId, 3000);

    expect(registry.retire(keyId, 4000))
      .toBe(false);
  });

  it("prevents revoked key re-registration", () => {
    const { registry, keyId } = fixture();

    registry.revoke(keyId, 3000);

    expect(() => registry.register({
      publicKey: signer.publicKey,
      purpose: "LINEAGE",
      validFrom: 4000,
      validUntil: null
    })).toThrow();
  });
});

describe("Registry integrity", () => {
  it("returns immutable entry metadata", () => {
    const { entry } = fixture();

    expect(Object.isFrozen(entry)).toBe(true);

    expect(Reflect.set(
      entry, "status", "REVOKED"
    )).toBe(false);
  });

  it("returns independent public key objects", () => {
    const { registry, entry, keyId } = fixture();
    const retrieved = registry.get(keyId);

    expect(retrieved?.publicKey)
      .not.toBe(entry.publicKey);

    expect(deriveAuditKeyId(
      retrieved!.publicKey
    )).toBe(keyId);
  });

  it("returns immutable authorization outcomes", () => {
    const { registry, keyId } = fixture();

    expect(Object.isFrozen(
      registry.resolveHistorical(
        keyId, "LINEAGE", 2000
      )
    )).toBe(true);

    expect(Object.isFrozen(
      registry.resolveHistorical(
        keyId, "SNAPSHOT", 2000
      )
    )).toBe(true);
  });

  it("returns a sorted immutable registry list", () => {
    const { registry } = fixture();

    registry.register({
      publicKey: alternate.publicKey,
      purpose: "SNAPSHOT",
      validFrom: start,
      validUntil: end
    });

    const entries = registry.list();

    expect(entries).toHaveLength(2);
    expect(Object.isFrozen(entries)).toBe(true);
    expect(entries.every(Object.isFrozen))
      .toBe(true);

    const ids = entries.map(entry => entry.keyId);

    expect(ids).toEqual([...ids].sort());
  });

  it("returns null for unknown key lookup", () => {
    const { registry } = fixture();

    expect(registry.get(
      deriveAuditKeyId(alternate.publicKey)
    )).toBeNull();

    expect(registry.get("invalid")).toBeNull();
  });

  it("isolates separate registry instances", () => {
    const { keyId } = fixture();
    const independent = new AuditKeyRegistry();

    expect(independent.get(keyId)).toBeNull();

    expect(independent.resolveHistorical(
      keyId, "LINEAGE", 2000
    ).status).toBe("DENIED");
  });
});
