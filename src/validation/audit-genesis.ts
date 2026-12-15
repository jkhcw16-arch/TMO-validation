import type { KeyObject } from "node:crypto";
import { verifyLineage } from "./audit-lineage.js";
import type { SignedAudit } from "./signed-audit.js";
import type { CheckpointStore } from "./audit-checkpoint.js";

export interface TrustedGenesis {
  readonly chainId: string;
  readonly expectedHead: string;
  readonly publicKey: KeyObject;
}

export interface GenesisInitializer {
  initialize(
    record: SignedAudit,
    trust: TrustedGenesis,
    store: CheckpointStore
  ): Promise<boolean>;
}

export async function initializeGenesis(
  record: SignedAudit,
  trust: TrustedGenesis,
  store: CheckpointStore
): Promise<boolean> {
  try {
    const { chainId, expectedHead, publicKey } = trust;

    if (
      typeof chainId !== "string" ||
      chainId.trim().length === 0 ||
      !/^[a-f0-9]{64}$/.test(expectedHead) ||
      publicKey.type !== "public" ||
      publicKey.asymmetricKeyType !== "ed25519"
    ) {
      return false;
    }

    const snapshot = JSON.parse(
      JSON.stringify(record)
    ) as SignedAudit;

    if (
      !verifyLineage(
        [snapshot],
        chainId,
        publicKey,
        expectedHead
      )
    ) {
      return false;
    }

    return await store.compareAndSet(
      chainId,
      null,
      {
        length: 1,
        head: expectedHead
      }
    );
  } catch {
    return false;
  }
}
