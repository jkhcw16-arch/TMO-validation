
import { createPublicKey } from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId,
  type AuditKeyPurpose,
  type AuditKeyStatus
} from "./audit-key-registry.js";

import {
  canonicalize,
  digest
} from "./canonical.js";

import {
  createImmutableSnapshot
} from "./immutable-snapshot.js";

import {
  checkAuditRecordLimits
} from "./audit-runtime-limits.js";

export const AUDIT_KEY_REGISTRY_STATE_SCHEMA =
  "TMO_AUDIT_KEY_REGISTRY_STATE_V1" as const;

export const MAX_AUDIT_REGISTRY_KEYS = 1000;

export interface SerializedAuditKeyEntry {
  readonly keyId: string;
  readonly publicKey: string;
  readonly purpose: AuditKeyPurpose;
  readonly status: AuditKeyStatus;
  readonly validFrom: number;
  readonly validUntil: number | null;
  readonly retiredAt: number | null;
  readonly revokedAt: number | null;
}

export interface AuditKeyRegistryState {
  readonly schema:
    typeof AUDIT_KEY_REGISTRY_STATE_SCHEMA;
  readonly entries:
    readonly SerializedAuditKeyEntry[];
}

export interface AuditKeyRegistrySnapshot {
  readonly state: AuditKeyRegistryState;
  readonly digest: string;
}

export type AuditKeyRegistryRestoreResult =
  | {
      readonly status: "RESTORED";
      readonly registry: AuditKeyRegistry;
      readonly digest: string;
    }
  | {
      readonly status: "REJECTED";
      readonly reason: string;
    };

function validTime(
  value: unknown
): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

function validNullableTime(
  value: unknown
): value is number | null {
  return value === null || validTime(value);
}

function validDigest(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

function rejected(
  reason: string
): AuditKeyRegistryRestoreResult {
  return Object.freeze({
    status: "REJECTED" as const,
    reason
  });
}

function validEntry(
  input: unknown
): input is SerializedAuditKeyEntry {
  if (
    input === null ||
    typeof input !== "object" ||
    Array.isArray(input)
  ) {
    return false;
  }

  if (
    Object.keys(input).sort().join(",") !==
    [
      "keyId",
      "publicKey",
      "purpose",
      "retiredAt",
      "revokedAt",
      "status",
      "validFrom",
      "validUntil"
    ].join(",")
  ) {
    return false;
  }

  const entry =
    input as SerializedAuditKeyEntry;

  if (
    !validDigest(entry.keyId) ||
    typeof entry.publicKey !== "string" ||
    entry.publicKey.length === 0 ||
    entry.publicKey.length > 128
  ) {
    return false;
  }

  if (
    entry.purpose !== "LINEAGE" &&
    entry.purpose !== "SNAPSHOT" &&
    entry.purpose !== "CHECKPOINT"
  ) {
    return false;
  }

  if (
    !validTime(entry.validFrom) ||
    !validNullableTime(entry.validUntil) ||
    !validNullableTime(entry.retiredAt) ||
    !validNullableTime(entry.revokedAt)
  ) {
    return false;
  }

  if (
    entry.validUntil !== null &&
    entry.validUntil <= entry.validFrom
  ) {
    return false;
  }

  if (
    entry.retiredAt !== null &&
    entry.retiredAt < entry.validFrom
  ) {
    return false;
  }

  if (
    entry.revokedAt !== null &&
    entry.revokedAt < entry.validFrom
  ) {
    return false;
  }

  if (
    entry.retiredAt !== null &&
    entry.revokedAt !== null &&
    entry.revokedAt < entry.retiredAt
  ) {
    return false;
  }

  switch (entry.status) {
    case "ACTIVE":
      return (
        entry.retiredAt === null &&
        entry.revokedAt === null
      );

    case "RETIRED":
      return (
        entry.retiredAt !== null &&
        entry.revokedAt === null
      );

    case "REVOKED":
      return entry.revokedAt !== null;

    default:
      return false;
  }
}

function decodeEntryPublicKey(
  entry: SerializedAuditKeyEntry
) {
  const bytes = Buffer.from(
    entry.publicKey,
    "base64"
  );

  if (
    bytes.toString("base64") !==
    entry.publicKey
  ) {
    throw new TypeError(
      "Noncanonical public key encoding"
    );
  }

  const publicKey = createPublicKey({
    key: bytes,
    type: "spki",
    format: "der"
  });

  if (
    publicKey.type !== "public" ||
    publicKey.asymmetricKeyType !== "ed25519"
  ) {
    throw new TypeError(
      "Invalid public key algorithm"
    );
  }

  const canonicalKey = publicKey.export({
    type: "spki",
    format: "der"
  }).toString("base64");

  if (canonicalKey !== entry.publicKey) {
    throw new TypeError(
      "Noncanonical public key representation"
    );
  }

  if (
    deriveAuditKeyId(publicKey) !== entry.keyId
  ) {
    throw new TypeError(
      "Public key identity mismatch"
    );
  }

  return publicKey;
}

export function captureAuditKeyRegistryState(
  registry: AuditKeyRegistry
): AuditKeyRegistrySnapshot {
  const registered = registry.list();

  if (
    registered.length >
    MAX_AUDIT_REGISTRY_KEYS
  ) {
    throw new RangeError(
      "Registry key limit exceeded"
    );
  }

  const entries:
    SerializedAuditKeyEntry[] =
    registered.map(entry =>
      Object.freeze({
        keyId: entry.keyId,

        publicKey: entry.publicKey.export({
          type: "spki",
          format: "der"
        }).toString("base64"),

        purpose: entry.purpose,
        status: entry.status,
        validFrom: entry.validFrom,
        validUntil: entry.validUntil,
        retiredAt: entry.retiredAt,
        revokedAt: entry.revokedAt
      })
    );

  entries.sort((a, b) =>
    a.keyId < b.keyId
      ? -1
      : a.keyId > b.keyId
        ? 1
        : 0
  );

  const state: AuditKeyRegistryState =
    Object.freeze({
      schema: AUDIT_KEY_REGISTRY_STATE_SCHEMA,
      entries: Object.freeze(entries)
    });

  const snapshot: AuditKeyRegistrySnapshot =
    Object.freeze({
      state,
      digest: digest(state)
    });

  if (
    checkAuditRecordLimits(snapshot).status
      !== "WITHIN_LIMITS"
  ) {
    throw new RangeError(
      "Registry state resource limit exceeded"
    );
  }

  return snapshot;
}

export function restoreAuditKeyRegistryState(
  input: unknown,
  trustedDigest: string
): AuditKeyRegistryRestoreResult {
  try {
    if (!validDigest(trustedDigest)) {
      return rejected(
        "Invalid trusted registry digest"
      );
    }

    if (
      checkAuditRecordLimits(input).status
        !== "WITHIN_LIMITS"
    ) {
      return rejected(
        "Registry state resource limits exceeded"
      );
    }

    const immutable =
      createImmutableSnapshot(input);

    const snapshot =
      immutable.value as unknown
        as AuditKeyRegistrySnapshot;

    if (
      snapshot === null ||
      typeof snapshot !== "object" ||
      Array.isArray(snapshot)
    ) {
      return rejected(
        "Invalid registry snapshot"
      );
    }

    if (
      Object.keys(snapshot)
        .sort()
        .join(",") !== "digest,state"
    ) {
      return rejected(
        "Invalid registry snapshot fields"
      );
    }

    if (
      !validDigest(snapshot.digest) ||
      snapshot.digest !== trustedDigest
    ) {
      return rejected(
        "Untrusted registry digest"
      );
    }

    const state = snapshot.state;

    if (
      state === null ||
      typeof state !== "object" ||
      Array.isArray(state)
    ) {
      return rejected(
        "Invalid registry state"
      );
    }

    if (
      Object.keys(state)
        .sort()
        .join(",") !== "entries,schema"
    ) {
      return rejected(
        "Invalid registry state fields"
      );
    }

    if (
      state.schema !==
      AUDIT_KEY_REGISTRY_STATE_SCHEMA
    ) {
      return rejected(
        "Unsupported registry state schema"
      );
    }

    if (
      !Array.isArray(state.entries) ||
      state.entries.length >
        MAX_AUDIT_REGISTRY_KEYS
    ) {
      return rejected(
        "Invalid registry entry collection"
      );
    }

    if (digest(state) !== trustedDigest) {
      return rejected(
        "Registry state digest mismatch"
      );
    }

    const registry = new AuditKeyRegistry();

    let previousKeyId: string | null = null;

    for (const entry of state.entries) {
      if (!validEntry(entry)) {
        return rejected(
          "Invalid registry lifecycle entry"
        );
      }

      if (
        previousKeyId !== null &&
        entry.keyId <= previousKeyId
      ) {
        return rejected(
          "Duplicate or unordered key identity"
        );
      }

      previousKeyId = entry.keyId;

      const publicKey =
        decodeEntryPublicKey(entry);

      const registered = registry.register({
        publicKey,
        purpose: entry.purpose,
        validFrom: entry.validFrom,
        validUntil: entry.validUntil
      });

      if (
        registered.keyId !== entry.keyId
      ) {
        return rejected(
          "Reconstructed key identity mismatch"
        );
      }

      if (entry.retiredAt !== null) {
        if (
          !registry.retire(
            entry.keyId,
            entry.retiredAt
          )
        ) {
          return rejected(
            "Retirement reconstruction failed"
          );
        }
      }

      if (entry.revokedAt !== null) {
        if (
          !registry.revoke(
            entry.keyId,
            entry.revokedAt
          )
        ) {
          return rejected(
            "Revocation reconstruction failed"
          );
        }
      }
    }

    const reconstructed =
      captureAuditKeyRegistryState(registry);

    if (
      reconstructed.digest !== trustedDigest ||
      canonicalize(reconstructed.state) !==
        canonicalize(state)
    ) {
      return rejected(
        "Registry reconstruction mismatch"
      );
    }

    return Object.freeze({
      status: "RESTORED" as const,
      registry,
      digest: reconstructed.digest
    });
  } catch {
    return rejected(
      "Registry state reconstruction failed"
    );
  }
}

export function verifyAuditKeyRegistryState(
  input: unknown,
  trustedDigest: string
): boolean {
  return restoreAuditKeyRegistryState(
    input,
    trustedDigest
  ).status === "RESTORED";
}
