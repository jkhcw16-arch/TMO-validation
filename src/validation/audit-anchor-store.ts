import type {
  AuditCheckpoint,
  CheckpointStore
} from "./audit-checkpoint.js";

import type {
  AnchorReader
} from "./audit-trust-anchor.js";

export class AuditAnchorStore implements AnchorReader {
  constructor(
    private readonly backend: CheckpointStore
  ) {}

  async read(
    chainId: string
  ): Promise<AuditCheckpoint | null> {
    if (!chainId.trim()) {
      throw new TypeError("Invalid chain identifier");
    }

    const checkpoint = await this.backend.read(chainId);

    if (checkpoint === null) {
      return null;
    }

    if (!this.isValid(checkpoint)) {
      throw new Error("Invalid anchor checkpoint");
    }

    return Object.freeze({
      length: checkpoint.length,
      head: checkpoint.head
    });
  }

  async compareAndSet(
    chainId: string,
    expected: AuditCheckpoint | null,
    next: AuditCheckpoint
  ): Promise<boolean> {
    try {
      if (
        !chainId.trim() ||
        !this.isValid(next)
      ) {
        return false;
      }

      if (expected === null) {
        if (next.length !== 1) {
          return false;
        }
      } else {
        if (
          !this.isValid(expected) ||
          next.length <= expected.length
        ) {
          return false;
        }
      }

      return await this.backend.compareAndSet(
        chainId,
        expected === null
          ? null
          : { ...expected },
        { ...next }
      );
    } catch {
      return false;
    }
  }

  private isValid(
    checkpoint: AuditCheckpoint
  ): boolean {
    return (
      Number.isSafeInteger(checkpoint.length) &&
      checkpoint.length >= 1 &&
      typeof checkpoint.head === "string" &&
      /^[a-f0-9]{64}$/.test(checkpoint.head)
    );
  }
}
