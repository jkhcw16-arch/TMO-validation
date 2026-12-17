
import { canonicalize, digest } from "./canonical.js";

export type SnapshotValue =
  | null
  | boolean
  | number
  | string
  | readonly SnapshotValue[]
  | { readonly [key: string]: SnapshotValue };

export interface ImmutableSnapshot {
  readonly value: SnapshotValue;
  readonly digest: string;
}

function deepFreeze(
  value: SnapshotValue
): SnapshotValue {
  if (
    value === null ||
    typeof value !== "object"
  ) {
    return value;
  }

  for (const child of Object.values(value)) {
    deepFreeze(child);
  }

  return Object.freeze(value);
}

export function createImmutableSnapshot(
  input: unknown
): ImmutableSnapshot {
  const serialized = canonicalize(input);

  const copied = JSON.parse(
    serialized
  ) as SnapshotValue;

  const value = deepFreeze(copied);

  if (canonicalize(value) !== serialized) {
    throw new Error(
      "Snapshot canonicalization mismatch"
    );
  }

  return Object.freeze({
    value,
    digest: digest(value)
  });
}

export function verifyImmutableSnapshot(
  snapshot: ImmutableSnapshot
): boolean {
  try {
    return (
      typeof snapshot.digest === "string" &&
      /^[a-f0-9]{64}$/.test(snapshot.digest) &&
      digest(snapshot.value) === snapshot.digest
    );
  } catch {
    return false;
  }
}
