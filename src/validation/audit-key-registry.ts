
import {
  createHash,
  createPublicKey,
  type KeyObject
} from "node:crypto";

import { verifyAuditKeyRotation, type AuditKeyRotationStatement } from "./audit-key-rotation.js";

export const AUDIT_KEY_REGISTRY_VERSION =
  "1.0.0" as const;

export type AuditKeyPurpose =
  | "LINEAGE"
  | "SNAPSHOT"
  | "CHECKPOINT";

export type AuditKeyStatus =
  | "ACTIVE"
  | "RETIRED"
  | "REVOKED";

export interface AuditKeyRegistration {
  readonly publicKey: KeyObject;
  readonly purpose: AuditKeyPurpose;
  readonly validFrom: number;
  readonly validUntil: number | null;
}

export interface AuditKeyEntry {
  readonly keyId: string;
  readonly publicKey: KeyObject;
  readonly purpose: AuditKeyPurpose;
  readonly status: AuditKeyStatus;
  readonly validFrom: number;
  readonly validUntil: number | null;
  readonly retiredAt: number | null;
  readonly revokedAt: number | null;
}

export type AuditKeyResolution =
  | {
      readonly status: "AUTHORIZED";
      readonly entry: AuditKeyEntry;
    }
  | {
      readonly status: "DENIED";
      readonly reason: string;
    };

export type AuditKeyTransitionResult =
  | { readonly status: "COMMITTED"; readonly rotationId: string; readonly statement: AuditKeyRotationStatement; readonly predecessor: AuditKeyEntry; readonly successor: AuditKeyEntry }
  | { readonly status: "REJECTED"; readonly reason: string };

function transitionRejected(reason: string): AuditKeyTransitionResult {
  return Object.freeze({ status: "REJECTED" as const, reason });
}

function validTime(value: unknown): value is number {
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

function validKeyId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

function denied(reason: string): AuditKeyResolution {
  return Object.freeze({
    status: "DENIED" as const,
    reason
  });
}

export function deriveAuditKeyId(
  publicKey: KeyObject
): string {
  if (
    publicKey.type !== "public" ||
    publicKey.asymmetricKeyType !== "ed25519"
  ) {
    throw new TypeError(
      "Ed25519 public key required"
    );
  }

  const encoded = publicKey.export({
    type: "spki",
    format: "der"
  });

  return createHash("sha256")
    .update("TMO_AUDIT_KEY_V1\0", "utf8")
    .update(encoded)
    .digest("hex");
}

function copyPublicKey(
  publicKey: KeyObject
): KeyObject {
  return createPublicKey({
    key: publicKey.export({
      type: "spki",
      format: "der"
    }),
    type: "spki",
    format: "der"
  });
}

function copyEntry(
  entry: AuditKeyEntry
): AuditKeyEntry {
  return Object.freeze({
    ...entry,
    publicKey: copyPublicKey(entry.publicKey)
  });
}

export class AuditKeyRegistry {
  readonly #entries =
    new Map<string, AuditKeyEntry>();

  register(
    registration: AuditKeyRegistration
  ): AuditKeyEntry {
    const {
      publicKey,
      purpose,
      validFrom,
      validUntil
    } = registration;

    if (!validPurpose(purpose)) {
      throw new TypeError("Invalid key purpose");
    }

    if (!validTime(validFrom)) {
      throw new TypeError(
        "Invalid authorization start"
      );
    }

    if (
      validUntil !== null &&
      (
        !validTime(validUntil) ||
        validUntil <= validFrom
      )
    ) {
      throw new TypeError(
        "Invalid authorization period"
      );
    }

    const keyId = deriveAuditKeyId(publicKey);

    if (this.#entries.has(keyId)) {
      throw new Error(
        "Key identity already registered"
      );
    }

    const entry: AuditKeyEntry = Object.freeze({
      keyId,
      publicKey: copyPublicKey(publicKey),
      purpose,
      status: "ACTIVE",
      validFrom,
      validUntil,
      retiredAt: null,
      revokedAt: null
    });

    this.#entries.set(keyId, entry);

    return copyEntry(entry);
  }

  get(keyId: string): AuditKeyEntry | null {
    if (!validKeyId(keyId)) {
      return null;
    }

    const entry = this.#entries.get(keyId);

    return entry ? copyEntry(entry) : null;
  }

  list(): readonly AuditKeyEntry[] {
    return Object.freeze(
      Array.from(
        this.#entries.values(),
        copyEntry
      ).sort((a, b) =>
        a.keyId.localeCompare(b.keyId)
      )
    );
  }

  retire(
    keyId: string,
    retiredAt: number
  ): boolean {
    const entry = this.#entries.get(keyId);

    if (
      !entry ||
      entry.status !== "ACTIVE" ||
      !validTime(retiredAt) ||
      retiredAt < entry.validFrom
    ) {
      return false;
    }

    this.#entries.set(
      keyId,
      Object.freeze({
        ...entry,
        status: "RETIRED",
        retiredAt
      })
    );

    return true;
  }

  revoke(
    keyId: string,
    revokedAt: number
  ): boolean {
    const entry = this.#entries.get(keyId);

    if (
      !entry ||
      entry.status === "REVOKED" ||
      !validTime(revokedAt) ||
      revokedAt < entry.validFrom ||
      (
        entry.retiredAt !== null &&
        revokedAt < entry.retiredAt
      )
    ) {
      return false;
    }

    this.#entries.set(
      keyId,
      Object.freeze({
        ...entry,
        status: "REVOKED",
        revokedAt
      })
    );

    return true;
  }

  rotate(input: unknown, trustedAt: number): AuditKeyTransitionResult {
    try {
      const verification = verifyAuditKeyRotation(input, this, trustedAt);
      if (verification.status !== "VERIFIED") return transitionRejected(verification.reason);
      const statement = verification.statement;
      const predecessor = this.#entries.get(statement.predecessorKeyId);
      if (!predecessor || predecessor.status !== "ACTIVE" || predecessor.purpose !== statement.purpose)
        return transitionRejected("Predecessor lifecycle mismatch");
      if (this.#entries.has(statement.successorKeyId)) return transitionRejected("Successor already registered");
      if (statement.effectiveAt !== trustedAt || trustedAt < predecessor.validFrom ||
          (predecessor.validUntil !== null && trustedAt >= predecessor.validUntil))
        return transitionRejected("Invalid transition time");
      const successorPublicKey = createPublicKey({
        key: Buffer.from(statement.successorPublicKey, "base64"), type: "spki", format: "der"
      });
      if (deriveAuditKeyId(successorPublicKey) !== statement.successorKeyId)
        return transitionRejected("Successor identity mismatch");
      const retiredPredecessor: AuditKeyEntry = Object.freeze({
        ...predecessor, status: "RETIRED", retiredAt: trustedAt
      });
      const activeSuccessor: AuditKeyEntry = Object.freeze({
        keyId: statement.successorKeyId, publicKey: copyPublicKey(successorPublicKey),
        purpose: statement.purpose, status: "ACTIVE", validFrom: trustedAt,
        validUntil: statement.validUntil, retiredAt: null, revokedAt: null
      });
      const result: AuditKeyTransitionResult = Object.freeze({
        status: "COMMITTED" as const, rotationId: verification.rotationId,
        statement, predecessor: copyEntry(retiredPredecessor), successor: copyEntry(activeSuccessor)
      });
      try {
        this.#entries.set(activeSuccessor.keyId, activeSuccessor);
        this.#entries.set(retiredPredecessor.keyId, retiredPredecessor);
      } catch {
        this.#entries.delete(activeSuccessor.keyId);
        this.#entries.set(predecessor.keyId, predecessor);
        return transitionRejected("Registry transition failed");
      }
      return result;
    } catch {
      return transitionRejected("Key succession failed");
    }
  }

  resolveForSigning(
    keyId: string,
    purpose: AuditKeyPurpose,
    at: number
  ): AuditKeyResolution {
    const result = this.resolveHistorical(
      keyId,
      purpose,
      at
    );

    if (result.status !== "AUTHORIZED") {
      return result;
    }

    if (result.entry.status !== "ACTIVE") {
      return denied(
        "Key is not active for new signatures"
      );
    }

    return result;
  }

  resolveHistorical(
    keyId: string,
    purpose: AuditKeyPurpose,
    at: number
  ): AuditKeyResolution {
    if (
      !validKeyId(keyId) ||
      !validPurpose(purpose) ||
      !validTime(at)
    ) {
      return denied(
        "Invalid key resolution request"
      );
    }

    const entry = this.#entries.get(keyId);

    if (!entry) {
      return denied("Unknown signing key");
    }

    if (entry.purpose !== purpose) {
      return denied("Key purpose mismatch");
    }

    if (entry.status === "REVOKED") {
      return denied("Signing key revoked");
    }

    if (at < entry.validFrom) {
      return denied(
        "Key authorization has not started"
      );
    }

    if (
      entry.validUntil !== null &&
      at >= entry.validUntil
    ) {
      return denied(
        "Key authorization expired"
      );
    }

    if (
      entry.retiredAt !== null &&
      at >= entry.retiredAt
    ) {
      return denied(
        "Key retired at requested time"
      );
    }

    return Object.freeze({
      status: "AUTHORIZED" as const,
      entry: copyEntry(entry)
    });
  }
}
