
import type { KeyObject } from "node:crypto";

import {
  SqliteAuditHistory
} from "./sqlite-audit-history.js";

import {
  restoreSignedSnapshot
} from "./signed-snapshot-audit.js";

import {
  verifyFrozenSnapshot,
  type ImmutableSnapshot
} from "./immutable-snapshot.js";

import {
  digest
} from "./canonical.js";

import type {
  SignedAudit
} from "./signed-audit.js";

export const AUDIT_RUNTIME_VERSION =
  "1.0.0" as const;

export interface AuditRuntimeTrust {
  readonly chainId: string;
  readonly lineageKey: KeyObject;
  readonly snapshotKey: KeyObject;
  readonly expectedHead: string;
}

export interface AuthenticatedHistoryEntry {
  readonly sequence: number;
  readonly recordDigest: string;
  readonly snapshot: ImmutableSnapshot;
}

export interface AuthenticatedHistory {
  readonly version: typeof AUDIT_RUNTIME_VERSION;
  readonly chainId: string;
  readonly head: string;
  readonly length: number;
  readonly entries: readonly AuthenticatedHistoryEntry[];
}

export type AuditRuntimeResult =
  | {
      readonly status: "VERIFIED";
      readonly history: AuthenticatedHistory;
    }
  | {
      readonly status: "UNVERIFIED";
      readonly reason: string;
    };

function unverified(
  reason: string
): AuditRuntimeResult {
  return Object.freeze({
    status: "UNVERIFIED",
    reason
  });
}

function isTrustedKey(
  key: KeyObject
): boolean {
  return (
    key.type === "public" &&
    key.asymmetricKeyType === "ed25519"
  );
}

function reconstructEntry(
  record: SignedAudit,
  sequence: number,
  trust: AuditRuntimeTrust
): AuthenticatedHistoryEntry | null {
  try {
    const payload = JSON.parse(record.payload);

    if (
      payload === null ||
      typeof payload !== "object" ||
      payload.chainId !== trust.chainId ||
      payload.sequence !== sequence
    ) {
      return null;
    }

    const snapshot = restoreSignedSnapshot(
      payload.data,
      trust.snapshotKey
    );

    if (
      snapshot === null ||
      !verifyFrozenSnapshot(snapshot)
    ) {
      return null;
    }

    return Object.freeze({
      sequence,
      recordDigest: digest(record),
      snapshot
    });
  } catch {
    return null;
  }
}

export class AuditRuntime {
  constructor(
    private readonly history: SqliteAuditHistory
  ) {}

  reconstruct(
    trust: AuditRuntimeTrust
  ): AuditRuntimeResult {
    try {
      if (
        typeof trust.chainId !== "string" ||
        trust.chainId.trim().length === 0 ||
        !/^[a-f0-9]{64}$/.test(
          trust.expectedHead
        ) ||
        !isTrustedKey(trust.lineageKey) ||
        !isTrustedKey(trust.snapshotKey)
      ) {
        return unverified(
          "Invalid trust configuration"
        );
      }

      const records = this.history.restore(
        trust.chainId,
        trust.lineageKey,
        trust.expectedHead
      );

      if (records === null) {
        return unverified(
          "Historical lineage verification failed"
        );
      }

      const entries: AuthenticatedHistoryEntry[] = [];

      for (
        let sequence = 0;
        sequence < records.length;
        sequence++
      ) {
        const record = records[sequence];

        if (!record) {
          return unverified(
            "Missing historical record"
          );
        }

        const entry = reconstructEntry(
          record,
          sequence,
          trust
        );

        if (entry === null) {
          return unverified(
            "Nested snapshot verification failed"
          );
        }

        entries.push(entry);
      }

      const history: AuthenticatedHistory =
        Object.freeze({
          version: AUDIT_RUNTIME_VERSION,
          chainId: trust.chainId,
          head: trust.expectedHead,
          length: entries.length,
          entries: Object.freeze(entries)
        });

      return Object.freeze({
        status: "VERIFIED",
        history
      });
    } catch {
      return unverified(
        "Runtime reconstruction failed"
      );
    }
  }
}
