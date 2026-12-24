import type {
  CoreAssertion,
  CoreAssertionKind,
  CoreConfidence
} from "./core-output.types.js";

const ASSERTION_KINDS: ReadonlySet<string> =
  new Set<CoreAssertionKind>([
    "OBSERVATION",
    "RELATION",
    "TEMPORAL_CHANGE",
    "CONTEXTUAL_CONDITION",
    "UNCERTAINTY"
  ]);

function nonEmptyString(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0
  );
}

function isRecord(
  value: unknown
): value is Record<string, unknown> {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value)
  ) {
    return false;
  }

  const prototype = Object.getPrototypeOf(value);

  return (
    prototype === Object.prototype ||
    prototype === null
  );
}

function exactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = []
): boolean {
  const allowed = new Set([
    ...required,
    ...optional
  ]);

  const keys = Reflect.ownKeys(value);

  for (const key of keys) {
    if (
      typeof key !== "string" ||
      !allowed.has(key)
    ) {
      return false;
    }

    const descriptor =
      Object.getOwnPropertyDescriptor(value, key);

    if (
      !descriptor ||
      !descriptor.enumerable ||
      !("value" in descriptor)
    ) {
      return false;
    }
  }

  return required.every(key =>
    Object.hasOwn(value, key)
  );
}

export function isCoreConfidence(
  value: unknown
): value is CoreConfidence {
  if (!isRecord(value)) {
    return false;
  }

  const status = Object.getOwnPropertyDescriptor(
    value,
    "status"
  );

  if (!status || !("value" in status)) {
    return false;
  }

  switch (status.value) {
    case "ESTABLISHED":
      return (
        exactKeys(value, ["status", "basis"]) &&
        (
          value.basis === "EVIDENCE" ||
          value.basis === "DERIVED"
        )
      );

    case "LIMITED":
    case "UNDETERMINED":
      return (
        exactKeys(value, ["status", "reason"]) &&
        nonEmptyString(value.reason)
      );

    default:
      return false;
  }
}

function isDenseArray(
  value: unknown
): value is unknown[] {
  if (!Array.isArray(value)) {
    return false;
  }

  if (
    Reflect.ownKeys(value).length !==
    value.length + 1
  ) {
    return false;
  }

  for (let i = 0; i < value.length; i++) {
    const descriptor =
      Object.getOwnPropertyDescriptor(
        value,
        String(i)
      );

    if (
      !descriptor ||
      !descriptor.enumerable ||
      !("value" in descriptor)
    ) {
      return false;
    }
  }

  return true;
}

export function isCoreAssertion(
  value: unknown
): value is CoreAssertion {
  try {
    if (!isRecord(value)) {
      return false;
    }

    if (
      !exactKeys(
        value,
        [
          "id",
          "kind",
          "statement",
          "evidence",
          "confidence"
        ],
        ["explanation"]
      )
    ) {
      return false;
    }

    if (
      !nonEmptyString(value.id) ||
      !nonEmptyString(value.statement) ||
      typeof value.kind !== "string" ||
      !ASSERTION_KINDS.has(value.kind)
    ) {
      return false;
    }

    if (!isDenseArray(value.evidence)) {
      return false;
    }

    for (const reference of value.evidence) {
      if (!nonEmptyString(reference)) {
        return false;
      }
    }

    if (!isCoreConfidence(value.confidence)) {
      return false;
    }

    if (
      Object.hasOwn(value, "explanation") &&
      !nonEmptyString(value.explanation)
    ) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
}

export function validateCoreAssertions(
  value: unknown
): value is readonly CoreAssertion[] {
  try {
    if (!isDenseArray(value)) {
      return false;
    }

    const identities = new Set<string>();

    for (const assertion of value) {
      if (!isCoreAssertion(assertion)) {
        return false;
      }

      const identity = assertion.id.trim();

      if (identities.has(identity)) {
        return false;
      }

      identities.add(identity);
    }

    return true;
  } catch {
    return false;
  }
}
