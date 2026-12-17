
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
  if (value === null || typeof value !== "object") {
    return value;
  }

  for (const child of Object.values(value)) {
    deepFreeze(child);
  }

  return Object.freeze(value);
}

function isDeeplyFrozen(
  value: unknown,
  ancestors = new WeakSet<object>()
): boolean {
  if (value === null || typeof value !== "object") {
    return true;
  }

  if (ancestors.has(value)) {
    return false;
  }

  if (!Object.isFrozen(value)) {
    return false;
  }

  ancestors.add(value);

  try {
    for (const key of Reflect.ownKeys(value)) {
      const descriptor =
        Object.getOwnPropertyDescriptor(value, key);

      if (!descriptor || !("value" in descriptor)) {
        return false;
      }

      if (!isDeeplyFrozen(descriptor.value, ancestors)) {
        return false;
      }
    }

    return true;
  } finally {
    ancestors.delete(value);
  }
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

/**
 * Verifies canonical content consistency.
 * Does not establish authenticity or provenance.
 */
export function verifyImmutableSnapshot(
  snapshot: unknown
): boolean {
  try {
    if (
      snapshot === null ||
      typeof snapshot !== "object" ||
      Array.isArray(snapshot)
    ) {
      return false;
    }

    const prototype = Object.getPrototypeOf(snapshot);

    if (
      prototype !== Object.prototype &&
      prototype !== null
    ) {
      return false;
    }

    const keys = Reflect.ownKeys(snapshot);

    if (
      keys.length !== 2 ||
      !keys.includes("value") ||
      !keys.includes("digest")
    ) {
      return false;
    }

    const valueDescriptor =
      Object.getOwnPropertyDescriptor(snapshot, "value");

    const digestDescriptor =
      Object.getOwnPropertyDescriptor(snapshot, "digest");

    if (
      !valueDescriptor ||
      !digestDescriptor ||
      !valueDescriptor.enumerable ||
      !digestDescriptor.enumerable ||
      !("value" in valueDescriptor) ||
      !("value" in digestDescriptor)
    ) {
      return false;
    }

    const suppliedDigest = digestDescriptor.value;

    return (
      typeof suppliedDigest === "string" &&
      /^[a-f0-9]{64}$/.test(suppliedDigest) &&
      digest(valueDescriptor.value) === suppliedDigest
    );
  } catch {
    return false;
  }
}

/**
 * Verifies content consistency and recursive
 * runtime immutability.
 */
export function verifyFrozenSnapshot(
  snapshot: unknown
): boolean {
  try {
    return (
      verifyImmutableSnapshot(snapshot) &&
      isDeeplyFrozen(snapshot)
    );
  } catch {
    return false;
  }
}
