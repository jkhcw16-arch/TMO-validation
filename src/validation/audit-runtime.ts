
import type { KeyObject } from "node:crypto";

import {
  SqliteAuditHistory
} from "./sqlite-audit-history.js";

import type { ImmutableSnapshot } from "./immutable-snapshot.js";
import { reconstructAuditEntry } from "./audit-authenticated-entry.js";

import {
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  validAuditRuntimeLimits,
  checkAuditHistoryLimits,
  checkAuditChainId,
  type AuditRuntimeLimits
} from "./audit-runtime-limits.js";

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

export class AuditRuntime {
  private readonly limits:
    Readonly<AuditRuntimeLimits>;

  constructor(
    private readonly history: SqliteAuditHistory,
    limits: AuditRuntimeLimits =
      DEFAULT_AUDIT_RUNTIME_LIMITS
  ) {
    if (!validAuditRuntimeLimits(limits)) {
      throw new TypeError(
        "Invalid audit runtime resource limits"
      );
    }

    this.limits = Object.freeze({
      ...limits
    });
  }

  reconstruct(
    trust: AuditRuntimeTrust
  ): AuditRuntimeResult {
    try {
      if (
        checkAuditChainId(
          trust.chainId,
          this.limits
        ).status !== "WITHIN_LIMITS" ||
        typeof trust.expectedHead !== "string" ||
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

      const checkpoint =
        this.history.readCheckpoint(
          trust.chainId
        );

      if (
        checkpoint === null ||
        checkpoint.head !== trust.expectedHead
      ) {
        return unverified(
          "Historical lineage verification failed"
        );
      }

      if (
        !Number.isSafeInteger(
          checkpoint.length
        ) ||
        checkpoint.length <= 0 ||
        checkpoint.length >
          this.limits.maxHistoryRecords
      ) {
        return unverified(
          "Historical record limit exceeded"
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

      if (
        records.length !== checkpoint.length
      ) {
        return unverified(
          "Historical checkpoint mismatch"
        );
      }

      const budget = checkAuditHistoryLimits(
        records,
        this.limits
      );

      if (
        budget.status !== "WITHIN_LIMITS"
      ) {
        return unverified(
          `Historical resource limit: ${budget.code}`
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

        const entry = reconstructAuditEntry(
          record,
          sequence,
          trust,
          this.limits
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
