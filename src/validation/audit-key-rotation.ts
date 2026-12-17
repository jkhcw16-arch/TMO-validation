
import {
  createPublicKey,
  type KeyObject
} from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId,
  type AuditKeyPurpose
} from "./audit-key-registry.js";

import {
  canonicalize,
  digest
} from "./canonical.js";

import {
  signAudit,
  verifyAudit,
  type SignedAudit
} from "./signed-audit.js";

import {
  createImmutableSnapshot
} from "./immutable-snapshot.js";

import {
  checkAuditRecordLimits
} from "./audit-runtime-limits.js";

export const AUDIT_KEY_ROTATION_SCHEMA =
  "TMO_AUDIT_KEY_ROTATION_V1" as const;

export interface AuditKeyRotationStatement {
  readonly schema:
    typeof AUDIT_KEY_ROTATION_SCHEMA;
  readonly predecessorKeyId: string;
  readonly successorKeyId: string;
  readonly successorPublicKey: string;
  readonly purpose: AuditKeyPurpose;
  readonly effectiveAt: number;
  readonly validUntil: number | null;
}

export interface SignedAuditKeyRotation {
  readonly statement: AuditKeyRotationStatement;
  readonly predecessorProof: SignedAudit;
  readonly successorProof: SignedAudit;
}

export type AuditKeyRotationResult =
  | {
      readonly status: "VERIFIED";
      readonly rotationId: string;
      readonly statement: AuditKeyRotationStatement;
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

function validPurpose(
  value: unknown
): value is AuditKeyPurpose {
  return (
    value === "LINEAGE" ||
    value === "SNAPSHOT" ||
    value === "CHECKPOINT"
  );
}

function validKeyId(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

function rejected(
  reason: string
): AuditKeyRotationResult {
  return Object.freeze({
    status: "REJECTED" as const,
    reason
  });
}

function requirePrivateKey(
  key: KeyObject
): void {
  if (
    key.type !== "private" ||
    key.asymmetricKeyType !== "ed25519"
  ) {
    throw new TypeError(
      "Ed25519 private key required"
    );
  }
}

function encodePublicKey(
  key: KeyObject
): string {
  if (
    key.type !== "public" ||
    key.asymmetricKeyType !== "ed25519"
  ) {
    throw new TypeError(
      "Ed25519 public key required"
    );
  }

  return key.export({
    type: "spki",
    format: "der"
  }).toString("base64");
}

function decodePublicKey(
  encoded: string
): KeyObject {
  if (
    typeof encoded !== "string" ||
    encoded.length === 0 ||
    encoded.length > 128
  ) {
    throw new TypeError(
      "Invalid encoded public key"
    );
  }

  const bytes = Buffer.from(
    encoded,
    "base64"
  );

  if (
    bytes.toString("base64") !== encoded
  ) {
    throw new TypeError(
      "Noncanonical public key encoding"
    );
  }

  const key = createPublicKey({
    key: bytes,
    type: "spki",
    format: "der"
  });

  if (
    key.type !== "public" ||
    key.asymmetricKeyType !== "ed25519" ||
    encodePublicKey(key) !== encoded
  ) {
    throw new TypeError(
      "Invalid Ed25519 public key"
    );
  }

  return key;
}

function validStatement(
  input: unknown
): input is AuditKeyRotationStatement {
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
      "effectiveAt",
      "predecessorKeyId",
      "purpose",
      "schema",
      "successorKeyId",
      "successorPublicKey",
      "validUntil"
    ].join(",")
  ) {
    return false;
  }

  const statement =
    input as AuditKeyRotationStatement;

  return (
    statement.schema ===
      AUDIT_KEY_ROTATION_SCHEMA &&
    validKeyId(statement.predecessorKeyId) &&
    validKeyId(statement.successorKeyId) &&
    statement.predecessorKeyId !==
      statement.successorKeyId &&
    typeof statement.successorPublicKey ===
      "string" &&
    validPurpose(statement.purpose) &&
    validTime(statement.effectiveAt) &&
    (
      statement.validUntil === null ||
      (
        validTime(statement.validUntil) &&
        statement.validUntil >
          statement.effectiveAt
      )
    )
  );
}

export function createAuditKeyRotation(
  predecessorPrivateKey: KeyObject,
  successorPrivateKey: KeyObject,
  purpose: AuditKeyPurpose,
  effectiveAt: number,
  validUntil: number | null
): SignedAuditKeyRotation {
  requirePrivateKey(
    predecessorPrivateKey
  );

  requirePrivateKey(
    successorPrivateKey
  );

  const predecessorPublicKey =
    createPublicKey(
      predecessorPrivateKey
    );

  const successorPublicKey =
    createPublicKey(
      successorPrivateKey
    );

  const statement:
    AuditKeyRotationStatement =
    Object.freeze({
      schema: AUDIT_KEY_ROTATION_SCHEMA,

      predecessorKeyId:
        deriveAuditKeyId(
          predecessorPublicKey
        ),

      successorKeyId:
        deriveAuditKeyId(
          successorPublicKey
        ),

      successorPublicKey:
        encodePublicKey(
          successorPublicKey
        ),

      purpose,
      effectiveAt,
      validUntil
    });

  if (!validStatement(statement)) {
    throw new TypeError(
      "Invalid key rotation statement"
    );
  }

  return Object.freeze({
    statement,

    predecessorProof: signAudit(
      statement,
      predecessorPrivateKey
    ),

    successorProof: signAudit(
      statement,
      successorPrivateKey
    )
  });
}

export function verifyAuditKeyRotation(
  input: unknown,
  registry: AuditKeyRegistry,
  trustedAt: number
): AuditKeyRotationResult {
  try {
    if (!validTime(trustedAt)) {
      return rejected(
        "Invalid trusted time"
      );
    }

    if (
      checkAuditRecordLimits(input).status
        !== "WITHIN_LIMITS"
    ) {
      return rejected(
        "Rotation resource limits exceeded"
      );
    }

    const snapshot =
      createImmutableSnapshot(input);

    const rotation =
      snapshot.value as unknown
        as SignedAuditKeyRotation;

    if (
      rotation === null ||
      typeof rotation !== "object" ||
      Array.isArray(rotation)
    ) {
      return rejected(
        "Invalid rotation envelope"
      );
    }

    if (
      Object.keys(rotation)
        .sort()
        .join(",") !==
      "predecessorProof,statement,successorProof"
    ) {
      return rejected(
        "Invalid rotation envelope fields"
      );
    }

    const statement = rotation.statement;

    if (!validStatement(statement)) {
      return rejected(
        "Invalid rotation statement"
      );
    }

    if (
      statement.effectiveAt !== trustedAt
    ) {
      return rejected(
        "Rotation time mismatch"
      );
    }

    const predecessor =
      registry.resolveForSigning(
        statement.predecessorKeyId,
        statement.purpose,
        trustedAt
      );

    if (
      predecessor.status !== "AUTHORIZED"
    ) {
      return rejected(
        "Predecessor is not authorized"
      );
    }

    if (
      registry.get(
        statement.successorKeyId
      ) !== null
    ) {
      return rejected(
        "Successor identity already registered"
      );
    }

    const successorPublicKey =
      decodePublicKey(
        statement.successorPublicKey
      );

    if (
      deriveAuditKeyId(
        successorPublicKey
      ) !== statement.successorKeyId
    ) {
      return rejected(
        "Successor key identity mismatch"
      );
    }

    const expectedPayload =
      canonicalize(statement);

    if (
      !verifyAudit(
        rotation.predecessorProof,
        predecessor.entry.publicKey
      )
    ) {
      return rejected(
        "Invalid predecessor signature"
      );
    }

    if (
      rotation.predecessorProof.payload
        !== expectedPayload
    ) {
      return rejected(
        "Predecessor statement mismatch"
      );
    }

    if (
      !verifyAudit(
        rotation.successorProof,
        successorPublicKey
      )
    ) {
      return rejected(
        "Invalid successor signature"
      );
    }

    if (
      rotation.successorProof.payload
        !== expectedPayload
    ) {
      return rejected(
        "Successor statement mismatch"
      );
    }

    return Object.freeze({
      status: "VERIFIED" as const,

      rotationId: digest(statement),

      statement: Object.freeze({
        ...statement
      })
    });
  } catch {
    return rejected(
      "Rotation verification failed"
    );
  }
}
