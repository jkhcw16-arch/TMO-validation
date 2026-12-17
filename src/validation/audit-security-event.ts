
import {
  createPublicKey,
  type KeyObject
} from "node:crypto";

import {
  deriveAuditKeyId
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
  createImmutableSnapshot,
  type SnapshotValue
} from "./immutable-snapshot.js";

import {
  checkAuditRecordLimits,
  checkAuditChainId
} from "./audit-runtime-limits.js";

export const AUDIT_SECURITY_EVENT_SCHEMA =
  "TMO_AUDIT_SECURITY_EVENT_V1" as const;

export type AuditSecurityEventType =
  | "REGISTRY_INITIALIZED"
  | "KEY_ROTATED"
  | "KEY_REVOKED"
  | "CHECKPOINT_ADVANCED";

export interface AuditSecurityEventInput {
  readonly registryId: string;
  readonly sequence: number;
  readonly eventType: AuditSecurityEventType;
  readonly timestamp: number;
  readonly previousEventDigest: string | null;
  readonly previousRevision: number | null;
  readonly revision: number;
  readonly previousStateDigest: string | null;
  readonly stateDigest: string;
  readonly data: unknown;
}

export interface AuditSecurityEventStatement {
  readonly schema:
    typeof AUDIT_SECURITY_EVENT_SCHEMA;

  readonly registryId: string;
  readonly sequence: number;
  readonly eventType: AuditSecurityEventType;
  readonly timestamp: number;
  readonly previousEventDigest: string | null;
  readonly previousRevision: number | null;
  readonly revision: number;
  readonly previousStateDigest: string | null;
  readonly stateDigest: string;
  readonly authorityKeyId: string;
  readonly data: SnapshotValue;
}

export interface SignedAuditSecurityEvent {
  readonly statement: AuditSecurityEventStatement;
  readonly proof: SignedAudit;
}

export interface AuditSecurityEventTrust {
  readonly registryId: string;
  readonly sequence: number;
  readonly eventType: AuditSecurityEventType;
  readonly previousEventDigest: string | null;
  readonly previousRevision: number | null;
  readonly revision: number;
  readonly previousStateDigest: string | null;
  readonly stateDigest: string;
  readonly trustedAt: number;
  readonly authorityPublicKey: KeyObject;
}

export type AuditSecurityEventResult =
  | {
      readonly status: "VERIFIED";
      readonly eventId: string;
      readonly eventDigest: string;
      readonly statement:
        AuditSecurityEventStatement;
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

function validEventType(
  value: unknown
): value is AuditSecurityEventType {
  return (
    value === "REGISTRY_INITIALIZED" ||
    value === "KEY_ROTATED" ||
    value === "KEY_REVOKED" ||
    value === "CHECKPOINT_ADVANCED"
  );
}

function rejected(
  reason: string
): AuditSecurityEventResult {
  return Object.freeze({
    status: "REJECTED" as const,
    reason
  });
}

function validStatement(
  input: unknown
): input is AuditSecurityEventStatement {
  if (
    input === null ||
    typeof input !== "object" ||
    Array.isArray(input)
  ) {
    return false;
  }

  const expectedFields = [
    "authorityKeyId",
    "data",
    "eventType",
    "previousEventDigest",
    "previousRevision",
    "previousStateDigest",
    "registryId",
    "revision",
    "schema",
    "sequence",
    "stateDigest",
    "timestamp"
  ];

  if (
    Object.keys(input).sort().join(",") !==
    expectedFields.sort().join(",")
  ) {
    return false;
  }

  const s =
    input as AuditSecurityEventStatement;

  if (
    s.schema !== AUDIT_SECURITY_EVENT_SCHEMA ||
    !validRegistryId(s.registryId) ||
    !validInteger(s.sequence) ||
    !validEventType(s.eventType) ||
    !validInteger(s.timestamp) ||
    !validInteger(s.revision) ||
    !validDigest(s.stateDigest) ||
    !validDigest(s.authorityKeyId)
  ) {
    return false;
  }

  if (
    s.eventType === "REGISTRY_INITIALIZED"
  ) {
    return (
      s.sequence === 0 &&
      s.revision === 0 &&
      s.previousEventDigest === null &&
      s.previousRevision === null &&
      s.previousStateDigest === null
    );
  }

  if (
    s.sequence === 0 ||
    !validDigest(s.previousEventDigest) ||
    !validInteger(s.previousRevision) ||
    !validDigest(s.previousStateDigest)
  ) {
    return false;
  }

  if (
    s.eventType === "KEY_ROTATED" ||
    s.eventType === "KEY_REVOKED"
  ) {
    return (
      s.previousRevision <
        Number.MAX_SAFE_INTEGER &&

      s.revision ===
        s.previousRevision + 1 &&

      s.stateDigest !==
        s.previousStateDigest
    );
  }

  if (
    s.eventType === "CHECKPOINT_ADVANCED"
  ) {
    return (
      s.revision === s.previousRevision &&
      s.stateDigest === s.previousStateDigest
    );
  }

  return false;
}

export function createAuditSecurityEvent(
  input: AuditSecurityEventInput,
  privateKey: KeyObject
): SignedAuditSecurityEvent {
  if (
    privateKey.type !== "private" ||
    privateKey.asymmetricKeyType !==
      "ed25519"
  ) {
    throw new TypeError(
      "Ed25519 security event private key required"
    );
  }

  if (
    checkAuditRecordLimits(input).status !==
      "WITHIN_LIMITS"
  ) {
    throw new RangeError(
      "Invalid security event input"
    );
  }

  const safe =
    createImmutableSnapshot(input)
      .value as unknown
        as AuditSecurityEventInput;

  const statement:
    AuditSecurityEventStatement =
      Object.freeze({
        schema:
          AUDIT_SECURITY_EVENT_SCHEMA,

        registryId: safe.registryId,
        sequence: safe.sequence,
        eventType: safe.eventType,
        timestamp: safe.timestamp,

        previousEventDigest:
          safe.previousEventDigest,

        previousRevision:
          safe.previousRevision,

        revision: safe.revision,

        previousStateDigest:
          safe.previousStateDigest,

        stateDigest:
          safe.stateDigest,

        authorityKeyId:
          deriveAuditKeyId(
            createPublicKey(privateKey)
          ),

        data:
          createImmutableSnapshot(
            safe.data
          ).value
      });

  if (!validStatement(statement)) {
    throw new TypeError(
      "Invalid security event transition"
    );
  }

  const envelope =
    Object.freeze({
      statement,

      proof: signAudit(
        statement,
        privateKey
      )
    });

  if (
    checkAuditRecordLimits(envelope)
      .status !== "WITHIN_LIMITS"
  ) {
    throw new RangeError(
      "Security event resource limit exceeded"
    );
  }

  return envelope;
}

export function verifyAuditSecurityEvent(
  input: unknown,
  trust: AuditSecurityEventTrust
): AuditSecurityEventResult {
  try {
    if (
      !validRegistryId(trust.registryId) ||
      !validInteger(trust.sequence) ||
      !validEventType(trust.eventType) ||
      !validInteger(trust.revision) ||
      !validInteger(trust.trustedAt) ||
      !validDigest(trust.stateDigest)
    ) {
      return rejected(
        "Invalid security event trust reference"
      );
    }

    if (
      trust.authorityPublicKey.type !==
        "public" ||

      trust.authorityPublicKey
        .asymmetricKeyType !== "ed25519"
    ) {
      return rejected(
        "Invalid security event authority"
      );
    }

    if (
      checkAuditRecordLimits(input)
        .status !== "WITHIN_LIMITS"
    ) {
      return rejected(
        "Security event resource limits exceeded"
      );
    }

    const envelope =
      createImmutableSnapshot(input)
        .value as unknown
          as SignedAuditSecurityEvent;

    if (
      envelope === null ||
      typeof envelope !== "object" ||
      Array.isArray(envelope) ||

      Object.keys(envelope)
        .sort()
        .join(",") !== "proof,statement"
    ) {
      return rejected(
        "Invalid security event envelope"
      );
    }

    const s = envelope.statement;

    if (!validStatement(s)) {
      return rejected(
        "Invalid security event statement"
      );
    }

    if (
      s.registryId !== trust.registryId ||
      s.sequence !== trust.sequence ||
      s.eventType !== trust.eventType ||
      s.timestamp !== trust.trustedAt ||

      s.previousEventDigest !==
        trust.previousEventDigest ||

      s.previousRevision !==
        trust.previousRevision ||

      s.revision !== trust.revision ||

      s.previousStateDigest !==
        trust.previousStateDigest ||

      s.stateDigest !== trust.stateDigest
    ) {
      return rejected(
        "Security event trust mismatch"
      );
    }

    const authorityKeyId =
      deriveAuditKeyId(
        trust.authorityPublicKey
      );

    if (
      s.authorityKeyId !== authorityKeyId
    ) {
      return rejected(
        "Security event authority mismatch"
      );
    }

    if (
      !envelope.proof ||

      envelope.proof.payload !==
        canonicalize(s)
    ) {
      return rejected(
        "Security event payload mismatch"
      );
    }

    if (
      !verifyAudit(
        envelope.proof,
        trust.authorityPublicKey
      )
    ) {
      return rejected(
        "Invalid security event signature"
      );
    }

    return Object.freeze({
      status: "VERIFIED" as const,

      eventId: digest(s),

      eventDigest: digest(envelope),

      statement: s
    });
  } catch {
    return rejected(
      "Security event verification failed"
    );
  }
}
