import type { KeyObject } from "node:crypto";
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
