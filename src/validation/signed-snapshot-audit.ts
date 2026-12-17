
import type { KeyObject } from "node:crypto";

import {
  createImmutableSnapshot,
  verifyImmutableSnapshot,
  verifyFrozenSnapshot,
  type ImmutableSnapshot
} from "./immutable-snapshot.js";

import {
  signAudit,
  verifyAudit,
  type SignedAudit
} from "./signed-audit.js";

export const SIGNED_SNAPSHOT_SCHEMA =
  "TMO_SIGNED_SNAPSHOT_V1" as const;

export function signSnapshot(
  input: unknown,
  privateKey: KeyObject
): SignedAudit {
  const snapshot = createImmutableSnapshot(input);

  return signAudit(
    {
      schema: SIGNED_SNAPSHOT_SCHEMA,
      snapshot
    },
    privateKey
  );
}

export function restoreSignedSnapshot(
  input: unknown,
  trustedKey: KeyObject
): ImmutableSnapshot | null {
  try {
    // Capture a detached, immutable audit envelope.
    const envelope =
      createImmutableSnapshot(input).value;

    // Authenticate before consuming the payload.
    if (!verifyAudit(envelope, trustedKey)) {
      return null;
    }

    const audit = envelope as unknown as SignedAudit;

    const record = JSON.parse(audit.payload);

    if (
      record === null ||
      typeof record !== "object" ||
      Array.isArray(record)
    ) {
      return null;
    }

    if (
      Object.keys(record).sort().join(",") !==
      "schema,snapshot"
    ) {
      return null;
    }

    if (record.schema !== SIGNED_SNAPSHOT_SCHEMA) {
      return null;
    }

    if (!verifyImmutableSnapshot(record.snapshot)) {
      return null;
    }

    const restored = createImmutableSnapshot(
      record.snapshot.value
    );

    if (restored.digest !== record.snapshot.digest) {
      return null;
    }

    if (!verifyFrozenSnapshot(restored)) {
      return null;
    }

    return restored;
  } catch {
    return null;
  }
}

export function verifySignedSnapshot(
  input: unknown,
  trustedKey: KeyObject
): boolean {
  return restoreSignedSnapshot(
    input,
    trustedKey
  ) !== null;
}
