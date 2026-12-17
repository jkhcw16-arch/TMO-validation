import { createHash } from "node:crypto";

type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

function normalize(
  value: unknown,
  ancestors: WeakSet<object>
): JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite number");
    }

    return Object.is(value, -0) ? 0 : value;
  }

  if (typeof value !== "object") {
    throw new TypeError(
      `Unsupported value: ${typeof value}`
    );
  }

  if (ancestors.has(value)) {
    throw new TypeError("Circular reference");
  }

  ancestors.add(value);

  try {
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError("Symbol properties unsupported");
    }

    if (Array.isArray(value)) {
      const output: JsonValue[] = [];

      if (
        Object.getOwnPropertyNames(value).length !==
        value.length + 1
      ) {
        throw new TypeError("Invalid array structure");
      }

      for (let i = 0; i < value.length; i++) {
        const descriptor =
          Object.getOwnPropertyDescriptor(value, String(i));

        if (
          !descriptor ||
          !("value" in descriptor) ||
          !descriptor.enumerable
        ) {
          throw new TypeError("Invalid array element");
        }

        output.push(
          normalize(descriptor.value, ancestors)
        );
      }

      return output;
    }

    const prototype = Object.getPrototypeOf(value);

    if (
      prototype !== Object.prototype &&
      prototype !== null
    ) {
      throw new TypeError("Unsupported object type");
    }

    const output: Record<string, JsonValue> =
      Object.create(null);

    for (
      const key of Object.getOwnPropertyNames(value).sort()
    ) {
      const descriptor =
        Object.getOwnPropertyDescriptor(value, key);

      if (
        !descriptor ||
        !("value" in descriptor) ||
        !descriptor.enumerable
      ) {
        throw new TypeError(
          `Unsupported property: ${key}`
        );
      }

      output[key] = normalize(
        descriptor.value,
        ancestors
      );
    }

    return output;
  } finally {
    ancestors.delete(value);
  }
}

export const canonicalize = (
  value: unknown
): string => {
  return JSON.stringify(
    normalize(value, new WeakSet<object>())
  );
};

export const digest = (
  value: unknown
): string => {
  return createHash("sha256")
    .update(canonicalize(value), "utf8")
    .digest("hex");
};
