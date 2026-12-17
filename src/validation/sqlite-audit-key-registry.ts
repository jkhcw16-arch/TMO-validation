
import { DatabaseSync } from "node:sqlite";
import { verifyAuditKeyRevocation, type AuditRevocationTrust } from "./audit-key-revocation.js";

import {
  AuditKeyRegistry
} from "./audit-key-registry.js";

import {
  captureAuditKeyRegistryState,
  restoreAuditKeyRegistryState,
  type AuditKeyRegistrySnapshot
} from "./audit-key-registry-state.js";

import {
  canonicalize
} from "./canonical.js";

import {
  checkAuditChainId,
  DEFAULT_AUDIT_RUNTIME_LIMITS
} from "./audit-runtime-limits.js";

export const SQLITE_AUDIT_KEY_REGISTRY_VERSION =
  "1.0.0" as const;

export interface StoredAuditKeyRegistry {
  readonly registryId: string;
  readonly revision: number;
  readonly digest: string;
  readonly snapshot: AuditKeyRegistrySnapshot;
}

export interface AuditRegistryCheckpoint {
  readonly revision: number;
  readonly digest: string;
}

export type AuditRegistryWriteResult =
  | {
      readonly status: "COMMITTED";
      readonly registryId: string;
      readonly revision: number;
      readonly digest: string;
    }
  | {
      readonly status: "REJECTED";
      readonly reason: string;
    }
  | {
      readonly status: "UNCONFIRMED";
      readonly reason: string;
    };

export type AuditRegistryReadResult =
  | {
      readonly status: "VERIFIED";
      readonly revision: number;
      readonly digest: string;
      readonly registry: AuditKeyRegistry;
    }
  | {
      readonly status: "UNVERIFIED";
      readonly reason: string;
    };

function validDigest(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

function validRevision(
  value: unknown
): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

function validRegistryId(
  value: string
): boolean {
  return (
    checkAuditChainId(value).status ===
    "WITHIN_LIMITS"
  );
}

function rejected(
  reason: string
): AuditRegistryWriteResult {
  return Object.freeze({
    status: "REJECTED" as const,
    reason
  });
}

function unconfirmed(
  reason: string
): AuditRegistryWriteResult {
  return Object.freeze({
    status: "UNCONFIRMED" as const,
    reason
  });
}

function unverified(
  reason: string
): AuditRegistryReadResult {
  return Object.freeze({
    status: "UNVERIFIED" as const,
    reason
  });
}

export class SqliteAuditKeyRegistry {
  readonly #db: DatabaseSync;

  constructor(path: string) {
    this.#db = new DatabaseSync(path);

    try {
      this.#db.exec(`
        PRAGMA busy_timeout = 5000;
        PRAGMA synchronous = FULL;

        CREATE TABLE IF NOT EXISTS
          audit_key_registries (
            registry_id TEXT PRIMARY KEY,
            revision INTEGER NOT NULL
              CHECK(revision >= 0),
            state_digest TEXT NOT NULL
              CHECK(length(state_digest) = 64),
            snapshot TEXT NOT NULL
          );
      `);
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  private transaction<T>(
    operation: () => T
  ): T {
    this.#db.exec("BEGIN IMMEDIATE");

    try {
      const result = operation();

      this.#db.exec("COMMIT");

      return result;
    } catch (error) {
      try {
        this.#db.exec("ROLLBACK");
      } catch {
        // Caller must reconcile uncertain state.
      }

      throw error;
    }
  }

  private readStored(
    registryId: string
  ): StoredAuditKeyRegistry | null {
    const maxBytes =
      DEFAULT_AUDIT_RUNTIME_LIMITS
        .maxRecordBytes;

    const row = this.#db.prepare(`
      SELECT
        revision,

        CASE
          WHEN typeof(state_digest) = 'text'
            AND length(
              CAST(state_digest AS BLOB)
            ) = 64
          THEN state_digest
          ELSE NULL
        END AS state_digest,

        CASE
          WHEN typeof(snapshot) = 'text'
            AND length(
              CAST(snapshot AS BLOB)
            ) <= ?
          THEN snapshot
          ELSE NULL
        END AS snapshot

      FROM audit_key_registries

      WHERE registry_id = ?
    `).get(maxBytes, registryId);

    if (!row) {
      return null;
    }

    if (
      !validRevision(row.revision) ||
      !validDigest(row.state_digest) ||
      typeof row.snapshot !== "string"
    ) {
      throw new Error(
        "Invalid stored registry state"
      );
    }

    const snapshot = JSON.parse(
      row.snapshot
    ) as AuditKeyRegistrySnapshot;

    const restored =
      restoreAuditKeyRegistryState(
        snapshot,
        row.state_digest
      );

    if (
      restored.status !== "RESTORED"
    ) {
      throw new Error(
        "Stored registry integrity failure"
      );
    }

    const reconstructed =
      captureAuditKeyRegistryState(
        restored.registry
      );

    if (
      canonicalize(reconstructed) !==
      row.snapshot
    ) {
      throw new Error(
        "Stored registry canonical mismatch"
      );
    }

    return Object.freeze({
      registryId,
      revision: row.revision,
      digest: row.state_digest,
      snapshot: reconstructed
    });
  }

  private assertStoredState(
    registryId: string,
    revision: number,
    expectedDigest: string
  ): void {
    const stored =
      this.readStored(registryId);

    if (
      stored === null ||
      stored.revision !== revision ||
      stored.digest !== expectedDigest
    ) {
      throw new Error(
        "Registry persistence verification failed"
      );
    }
  }

  readCheckpoint(
    registryId: string
  ): AuditRegistryCheckpoint | null {
    if (!validRegistryId(registryId)) {
      return null;
    }

    try {
      const stored =
        this.readStored(registryId);

      if (!stored) {
        return null;
      }

      return Object.freeze({
        revision: stored.revision,
        digest: stored.digest
      });
    } catch {
      return null;
    }
  }

  initialize(
    registryId: string,
    input: unknown,
    trustedGenesisDigest: string
  ): AuditRegistryWriteResult {
    if (
      !validRegistryId(registryId) ||
      !validDigest(trustedGenesisDigest)
    ) {
      return rejected(
        "Invalid registry genesis reference"
      );
    }

    const restored =
      restoreAuditKeyRegistryState(
        input,
        trustedGenesisDigest
      );

    if (
      restored.status !== "RESTORED"
    ) {
      return rejected(restored.reason);
    }

    try {
      const snapshot =
        captureAuditKeyRegistryState(
          restored.registry
        );

      return this.transaction(
        (): AuditRegistryWriteResult => {
          const existing =
            this.readStored(registryId);

          if (existing !== null) {
            return rejected(
              "Registry already initialized"
            );
          }

          const inserted =
            this.#db.prepare(`
              INSERT INTO audit_key_registries (
                registry_id,
                revision,
                state_digest,
                snapshot
              )
              VALUES (?, 0, ?, ?)
            `).run(
              registryId,
              snapshot.digest,
              canonicalize(snapshot)
            );

          if (inserted.changes !== 1) {
            throw new Error(
              "Registry genesis insertion failed"
            );
          }

          this.assertStoredState(
            registryId,
            0,
            snapshot.digest
          );

          return Object.freeze({
            status: "COMMITTED" as const,
            registryId,
            revision: 0,
            digest: snapshot.digest
          });
        }
      );
    } catch {
      return unconfirmed(
        "Registry genesis persistence failed"
      );
    }
  }

  restore(
    registryId: string,
    trustedRevision: number,
    trustedDigest: string
  ): AuditRegistryReadResult {
    if (
      !validRegistryId(registryId) ||
      !validRevision(trustedRevision) ||
      !validDigest(trustedDigest)
    ) {
      return unverified(
        "Invalid trusted registry reference"
      );
    }

    try {
      const stored =
        this.readStored(registryId);

      if (
        stored === null ||
        stored.revision !== trustedRevision ||
        stored.digest !== trustedDigest
      ) {
        return unverified(
          "Registry checkpoint mismatch"
        );
      }

      const restored =
        restoreAuditKeyRegistryState(
          stored.snapshot,
          trustedDigest
        );

      if (
        restored.status !== "RESTORED"
      ) {
        return unverified(restored.reason);
      }

      return Object.freeze({
        status: "VERIFIED" as const,
        revision: stored.revision,
        digest: stored.digest,
        registry: restored.registry
      });
    } catch {
      return unverified(
        "Registry reconstruction failed"
      );
    }
  }

  rotate(
    registryId: string,
    input: unknown,
    trustedAt: number,
    expectedRevision: number,
    expectedDigest: string
  ): AuditRegistryWriteResult {
    if (
      !validRegistryId(registryId) ||
      !validRevision(expectedRevision) ||
      expectedRevision >=
        Number.MAX_SAFE_INTEGER ||
      !validDigest(expectedDigest) ||
      !validRevision(trustedAt)
    ) {
      return rejected(
        "Invalid rotation trust reference"
      );
    }

    try {
      return this.transaction(
        (): AuditRegistryWriteResult => {
          const stored =
            this.readStored(registryId);

          if (
            stored === null ||
            stored.revision !==
              expectedRevision ||
            stored.digest !== expectedDigest
          ) {
            return rejected(
              "Registry compare-and-set mismatch"
            );
          }

          const restored =
            restoreAuditKeyRegistryState(
              stored.snapshot,
              expectedDigest
            );

          if (
            restored.status !== "RESTORED"
          ) {
            return rejected(restored.reason);
          }

          const transition =
            restored.registry.rotate(
              input,
              trustedAt
            );

          if (
            transition.status !== "COMMITTED"
          ) {
            return rejected(
              transition.reason
            );
          }

          const next =
            captureAuditKeyRegistryState(
              restored.registry
            );

          const nextRevision =
            expectedRevision + 1;

          if (
            next.digest === expectedDigest
          ) {
            return rejected(
              "Registry transition made no change"
            );
          }

          const updated =
            this.#db.prepare(`
              UPDATE audit_key_registries

              SET
                revision = ?,
                state_digest = ?,
                snapshot = ?

              WHERE registry_id = ?
                AND revision = ?
                AND state_digest = ?
            `).run(
              nextRevision,
              next.digest,
              canonicalize(next),
              registryId,
              expectedRevision,
              expectedDigest
            );

          if (updated.changes !== 1) {
            throw new Error(
              "Registry atomic update failed"
            );
          }

          this.assertStoredState(
            registryId,
            nextRevision,
            next.digest
          );

          return Object.freeze({
            status: "COMMITTED" as const,
            registryId,
            revision: nextRevision,
            digest: next.digest
          });
        }
      );
    } catch {
      return unconfirmed(
        "Registry rotation persistence failed"
      );
    }
  }


  revoke(input: unknown, trust: AuditRevocationTrust): AuditRegistryWriteResult {
    const { registryId, expectedRevision, expectedDigest } = trust;
    if (!validRegistryId(registryId) || !validRevision(expectedRevision) ||
        expectedRevision >= Number.MAX_SAFE_INTEGER || !validDigest(expectedDigest)) {
      return rejected("Invalid revocation trust reference");
    }
    try {
      return this.transaction((): AuditRegistryWriteResult => {
        const stored = this.readStored(registryId);
        if (!stored || stored.revision !== expectedRevision || stored.digest !== expectedDigest) {
          return rejected("Registry compare-and-set mismatch");
        }
        const restored = restoreAuditKeyRegistryState(stored.snapshot, expectedDigest);
        if (restored.status !== "RESTORED") return rejected(restored.reason);
        const verified = verifyAuditKeyRevocation(input, restored.registry, trust);
        if (verified.status !== "VERIFIED") return rejected(verified.reason);
        if (!restored.registry.revoke(verified.statement.targetKeyId, verified.statement.effectiveAt)) {
          return rejected("Revocation lifecycle transition failed");
        }
        const next = captureAuditKeyRegistryState(restored.registry);
        const revision = expectedRevision + 1;
        if (next.digest === expectedDigest) return rejected("Registry transition made no change");
        const updated = this.#db.prepare(`
          UPDATE audit_key_registries SET revision = ?, state_digest = ?, snapshot = ?
          WHERE registry_id = ? AND revision = ? AND state_digest = ?
        `).run(revision, next.digest, canonicalize(next), registryId, expectedRevision, expectedDigest);
        if (updated.changes !== 1) throw new Error("Registry atomic revocation failed");
        this.assertStoredState(registryId, revision, next.digest);
        return Object.freeze({ status: "COMMITTED" as const, registryId, revision, digest: next.digest });
      });
    } catch {
      return unconfirmed("Registry revocation persistence failed");
    }
  }

  close(): void {
    this.#db.close();
  }
}
