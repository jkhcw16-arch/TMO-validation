
import {
  createPublicKey,
  type KeyObject
} from "node:crypto";

import {
  AuditKeyRegistry,
  deriveAuditKeyId
} from "./audit-key-registry.js";

import {
  captureAuditKeyRegistryState
} from "./audit-key-registry-state.js";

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
  checkAuditRecordLimits,
  checkAuditChainId
} from "./audit-runtime-limits.js";

export const AUDIT_KEY_REVOCATION_SCHEMA =
  "TMO_AUDIT_KEY_REVOCATION_V1" as const;

export type AuditRevocationReason =
  | "KEY_COMPROMISE"
  | "AUTHORIZATION_WITHDRAWN"
  | "POLICY_VIOLATION"
  | "ADMINISTRATIVE_REVOCATION";

export interface AuditKeyRevocationStatement {
  readonly schema:
    typeof AUDIT_KEY_REVOCATION_SCHEMA;

  readonly registryId: string;
  readonly expectedRevision: number;
  readonly expectedDigest: string;
  readonly authorityKeyId: string;
  readonly targetKeyId: string;
  readonly effectiveAt: number;
  readonly reason: AuditRevocationReason;
}

export interface SignedAuditKeyRevocation {
  readonly statement:
    AuditKeyRevocationStatement;

  readonly authorityProof: SignedAudit;
}

export interface AuditRevocationTrust {
  readonly registryId: string;
  readonly expectedRevision: number;
  readonly expectedDigest: string;
  readonly authorityPublicKey: KeyObject;
  readonly trustedAt: number;
}

export type AuditKeyRevocationResult =
  | {
      readonly status: "VERIFIED";
      readonly revocationId: string;
      readonly statement:
        AuditKeyRevocationStatement;
    }
  | {
      readonly status: "REJECTED";
      readonly reason: string;
    };

function validInteger(
  value: unknown
): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

function validDigest(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

function validRegistryId(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    checkAuditChainId(value).status ===
      "WITHIN_LIMITS"
  );
}

function validReason(
  value: unknown
): value is AuditRevocationReason {
  return (
    value === "KEY_COMPROMISE" ||
    value === "AUTHORIZATION_WITHDRAWN" ||
    value === "POLICY_VIOLATION" ||
    value === "ADMINISTRATIVE_REVOCATION"
  );
}

function rejected(
  reason: string
): AuditKeyRevocationResult {
  return Object.freeze({
    status: "REJECTED" as const,
    reason
  });
}

function validStatement(
  input: unknown
): input is AuditKeyRevocationStatement {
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
      "authorityKeyId",
      "effectiveAt",
      "expectedDigest",
      "expectedRevision",
      "reason",
      "registryId",
      "schema",
      "targetKeyId"
    ].join(",")
  ) {
    return false;
  }

  const statement =
    input as AuditKeyRevocationStatement;

  return (
    statement.schema ===
      AUDIT_KEY_REVOCATION_SCHEMA &&

    validRegistryId(
      statement.registryId
    ) &&

    validInteger(
      statement.expectedRevision
    ) &&

    validDigest(
      statement.expectedDigest
    ) &&

    validDigest(
      statement.authorityKeyId
    ) &&

    validDigest(
      statement.targetKeyId
    ) &&

    statement.authorityKeyId !==
      statement.targetKeyId &&

    validInteger(
      statement.effectiveAt
    ) &&

    validReason(statement.reason)
  );
}

export function createAuditKeyRevocation(
  authorityPrivateKey: KeyObject,
  registryId: string,
  expectedRevision: number,
  expectedDigest: string,
  targetKeyId: string,
  effectiveAt: number,
  reason: AuditRevocationReason
): SignedAuditKeyRevocation {
  if (
    authorityPrivateKey.type !== "private" ||
    authorityPrivateKey.asymmetricKeyType
      !== "ed25519"
  ) {
    throw new TypeError(
      "Ed25519 administrative private key required"
    );
  }

  const authorityPublicKey =
    createPublicKey(authorityPrivateKey);

  const statement:
    AuditKeyRevocationStatement =
    Object.freeze({
      schema: AUDIT_KEY_REVOCATION_SCHEMA,

      registryId,
      expectedRevision,
      expectedDigest,

      authorityKeyId:
        deriveAuditKeyId(
          authorityPublicKey
        ),

      targetKeyId,
      effectiveAt,
      reason
    });

  if (!validStatement(statement)) {
    throw new TypeError(
      "Invalid key revocation statement"
    );
  }

  return Object.freeze({
    statement,

    authorityProof: signAudit(
      statement,
      authorityPrivateKey
    )
  });
}

export function verifyAuditKeyRevocation(
  input: unknown,
  registry: AuditKeyRegistry,
  trust: AuditRevocationTrust
): AuditKeyRevocationResult {
  try {
    if (
      !validRegistryId(trust.registryId) ||
      !validInteger(trust.expectedRevision) ||
      !validDigest(trust.expectedDigest) ||
      !validInteger(trust.trustedAt)
    ) {
      return rejected(
        "Invalid revocation trust reference"
      );
    }

    if (
      trust.authorityPublicKey.type !==
        "public" ||

      trust.authorityPublicKey
        .asymmetricKeyType !== "ed25519"
    ) {
      return rejected(
        "Invalid administrative public key"
      );
    }

    if (
      checkAuditRecordLimits(input).status
        !== "WITHIN_LIMITS"
    ) {
      return rejected(
        "Revocation resource limits exceeded"
      );
    }

    const immutable =
      createImmutableSnapshot(input);

    const revocation =
      immutable.value as unknown
        as SignedAuditKeyRevocation;

    if (
      revocation === null ||
      typeof revocation !== "object" ||
      Array.isArray(revocation)
    ) {
      return rejected(
        "Invalid revocation envelope"
      );
    }

    if (
      Object.keys(revocation)
        .sort()
        .join(",") !==
      "authorityProof,statement"
    ) {
      return rejected(
        "Invalid revocation envelope fields"
      );
    }

    const statement =
      revocation.statement;

    if (!validStatement(statement)) {
      return rejected(
        "Invalid revocation statement"
      );
    }

    if (
      statement.registryId !==
        trust.registryId ||

      statement.expectedRevision !==
        trust.expectedRevision ||

      statement.expectedDigest !==
        trust.expectedDigest ||

      statement.effectiveAt !==
        trust.trustedAt
    ) {
      return rejected(
        "Revocation trust reference mismatch"
      );
    }

    const authorityKeyId =
      deriveAuditKeyId(
        trust.authorityPublicKey
      );

    if (
      statement.authorityKeyId !==
      authorityKeyId
    ) {
      return rejected(
        "Administrative identity mismatch"
      );
    }

    if (
      registry.get(authorityKeyId) !== null
    ) {
      return rejected(
        "Administrative and operational keys must be separate"
      );
    }

    if (
      !verifyAudit(
        revocation.authorityProof,
        trust.authorityPublicKey
      )
    ) {
      return rejected(
        "Invalid administrative signature"
      );
    }

    if (
      revocation.authorityProof.payload !==
      canonicalize(statement)
    ) {
      return rejected(
        "Signed revocation statement mismatch"
      );
    }

    const current =
      captureAuditKeyRegistryState(registry);

    if (
      current.digest !==
      trust.expectedDigest
    ) {
      return rejected(
        "Registry state digest mismatch"
      );
    }

    const target =
      registry.get(statement.targetKeyId);

    if (!target) {
      return rejected(
        "Unknown revocation target"
      );
    }

    if (target.status === "REVOKED") {
      return rejected(
        "Target key already revoked"
      );
    }

    if (
      statement.effectiveAt <
        target.validFrom ||

      (
        target.retiredAt !== null &&
        statement.effectiveAt <
          target.retiredAt
      )
    ) {
      return rejected(
        "Invalid revocation chronology"
      );
    }

    return Object.freeze({
      status: "VERIFIED" as const,

      revocationId: digest(statement),

      statement: Object.freeze({
        ...statement
      })
    });
  } catch {
    return rejected(
      "Revocation verification failed"
    );
  }
}
