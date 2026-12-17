
import type { KeyObject } from "node:crypto";

import {
  SqliteAuditHistory
} from "./sqlite-audit-history.js";

import {
  AuditRuntime,
  type AuditRuntimeTrust
} from "./audit-runtime.js";

import {
  createImmutableSnapshot,
  verifyFrozenSnapshot
} from "./immutable-snapshot.js";

import {
  restoreSignedSnapshot
} from "./signed-snapshot-audit.js";

import {
  verifyLineage
} from "./audit-lineage.js";

import {
  digest
} from "./canonical.js";

import type {
  SignedAudit
} from "./signed-audit.js";

export interface AuditWriterTrust {
  readonly chainId: string;
  readonly lineageKey: KeyObject;
  readonly snapshotKey: KeyObject;
}

export interface AuditGenesisTrust
  extends AuditWriterTrust {
  readonly expectedGenesisHead: string;
}

export interface AuditAppendTrust
  extends AuditWriterTrust {
  readonly expectedHead: string;
}

export type AuditWriteResult =
  | {
      readonly status: "COMMITTED";
      readonly chainId: string;
      readonly sequence: number;
      readonly head: string;
      readonly snapshotDigest: string;
    }
  | {
      readonly status: "REJECTED";
      readonly reason: string;
    }
  | {
      readonly status: "UNCONFIRMED";
      readonly reason: string;
    };

function rejected(
  reason: string
): AuditWriteResult {
  return Object.freeze({
    status: "REJECTED",
    reason
  });
}

function unconfirmed(
  reason: string
): AuditWriteResult {
  return Object.freeze({
    status: "UNCONFIRMED",
    reason
  });
}

function validHead(
  head: string
): boolean {
  return (
    typeof head === "string" &&
    /^[a-f0-9]{64}$/.test(head)
  );
}

function validTrust(
  trust: AuditWriterTrust
): boolean {
  return (
    typeof trust.chainId === "string" &&
    trust.chainId.trim().length > 0 &&
    trust.lineageKey.type === "public" &&
    trust.lineageKey.asymmetricKeyType === "ed25519" &&
    trust.snapshotKey.type === "public" &&
    trust.snapshotKey.asymmetricKeyType === "ed25519"
  );
}

function copyRecord(
  input: unknown
): SignedAudit {
  return createImmutableSnapshot(input)
    .value as unknown as SignedAudit;
}

function verifyNestedSnapshot(
  record: SignedAudit,
  snapshotKey: KeyObject
): string | null {
  try {
    const payload = JSON.parse(record.payload);

    if (
      payload === null ||
      typeof payload !== "object" ||
      Array.isArray(payload)
    ) {
      return null;
    }

    const snapshot = restoreSignedSnapshot(
      payload.data,
      snapshotKey
    );

    if (
      snapshot === null ||
      !verifyFrozenSnapshot(snapshot)
    ) {
      return null;
    }

    return snapshot.digest;
  } catch {
    return null;
  }
}

export class AuditRuntimeWriter {
  private readonly runtime: AuditRuntime;

  constructor(
    private readonly history: SqliteAuditHistory
  ) {
    this.runtime = new AuditRuntime(history);
  }

  private confirm(
    trust: AuditWriterTrust,
    head: string,
    sequence: number,
    snapshotDigest: string
  ): AuditWriteResult {
    const configuration: AuditRuntimeTrust = {
      chainId: trust.chainId,
      lineageKey: trust.lineageKey,
      snapshotKey: trust.snapshotKey,
      expectedHead: head
    };

    const result = this.runtime.reconstruct(
      configuration
    );

    if (result.status !== "VERIFIED") {
      return unconfirmed(
        "Committed state could not be authenticated"
      );
    }

    const entry =
      result.history.entries[sequence];

    if (
      result.history.length !== sequence + 1 ||
      !entry ||
      entry.recordDigest !== head ||
      entry.snapshot.digest !== snapshotDigest
    ) {
      return unconfirmed(
        "Committed state does not match expected result"
      );
    }

    return Object.freeze({
      status: "COMMITTED",
      chainId: trust.chainId,
      sequence,
      head,
      snapshotDigest
    });
  }

  initialize(
    input: unknown,
    trust: AuditGenesisTrust
  ): AuditWriteResult {
    let attempted = false;

    try {
      if (
        !validTrust(trust) ||
        !validHead(trust.expectedGenesisHead)
      ) {
        return rejected(
          "Invalid genesis trust configuration"
        );
      }

      const record = copyRecord(input);
      const head = digest(record);

      if (
        head !== trust.expectedGenesisHead ||
        !verifyLineage(
          [record],
          trust.chainId,
          trust.lineageKey,
          head
        )
      ) {
        return rejected(
          "Genesis lineage verification failed"
        );
      }

      const snapshotDigest =
        verifyNestedSnapshot(
          record,
          trust.snapshotKey
        );

      if (snapshotDigest === null) {
        return rejected(
          "Genesis snapshot verification failed"
        );
      }

      attempted = true;

      const initialized =
        this.history.initialize(record, {
          chainId: trust.chainId,
          publicKey: trust.lineageKey,
          expectedHead: head
        });

      if (!initialized) {
        return unconfirmed(
          "Genesis persistence was not confirmed"
        );
      }

      return this.confirm(
        trust,
        head,
        0,
        snapshotDigest
      );
    } catch {
      return attempted
        ? unconfirmed("Genesis write outcome uncertain")
        : rejected("Genesis validation failed");
    }
  }

  append(
    input: unknown,
    trust: AuditAppendTrust
  ): AuditWriteResult {
    let attempted = false;

    try {
      if (
        !validTrust(trust) ||
        !validHead(trust.expectedHead)
      ) {
        return rejected(
          "Invalid append trust configuration"
        );
      }

      const record = copyRecord(input);

      const current = this.runtime.reconstruct({
        chainId: trust.chainId,
        lineageKey: trust.lineageKey,
        snapshotKey: trust.snapshotKey,
        expectedHead: trust.expectedHead
      });

      if (current.status !== "VERIFIED") {
        return rejected(
          "Existing history could not be authenticated"
        );
      }

      const records = this.history.restore(
        trust.chainId,
        trust.lineageKey,
        trust.expectedHead
      );

      if (
        records === null ||
        records.length !== current.history.length
      ) {
        return rejected(
          "Historical state changed or is unavailable"
        );
      }

      const head = digest(record);

      if (
        !verifyLineage(
          [...records, record],
          trust.chainId,
          trust.lineageKey,
          head
        )
      ) {
        return rejected(
          "Candidate lineage verification failed"
        );
      }

      const snapshotDigest =
        verifyNestedSnapshot(
          record,
          trust.snapshotKey
        );

      if (snapshotDigest === null) {
        return rejected(
          "Candidate snapshot verification failed"
        );
      }

      attempted = true;

      const appended = this.history.append(
        trust.chainId,
        record,
        trust.lineageKey,
        trust.expectedHead
      );

      if (!appended) {
        return unconfirmed(
          "Append persistence was not confirmed"
        );
      }

      return this.confirm(
        trust,
        head,
        records.length,
        snapshotDigest
      );
    } catch {
      return attempted
        ? unconfirmed("Append outcome uncertain")
        : rejected("Append validation failed");
    }
  }
}
