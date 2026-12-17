
import { types } from "node:util";
import { Buffer } from "node:buffer";

export interface AuditRuntimeLimits {
  readonly maxRecordBytes: number;
  readonly maxStringBytes: number;
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxObjectKeys: number;
  readonly maxArrayLength: number;
  readonly maxHistoryRecords: number;
  readonly maxHistoryBytes: number;
  readonly maxChainIdBytes: number;
}

export const DEFAULT_AUDIT_RUNTIME_LIMITS:
  Readonly<AuditRuntimeLimits> = Object.freeze({
    maxRecordBytes: 1_048_576,
    maxStringBytes: 1_048_576,
    maxDepth: 32,
    maxNodes: 50_000,
    maxObjectKeys: 1_024,
    maxArrayLength: 10_000,
    maxHistoryRecords: 1_000,
    maxHistoryBytes: 33_554_432,
    maxChainIdBytes: 256
  });

export type AuditLimitCode =
  | "INVALID_LIMITS"
  | "INVALID_VALUE"
  | "UNSUPPORTED_OBJECT"
  | "CIRCULAR_REFERENCE"
  | "RECORD_BYTES"
  | "STRING_BYTES"
  | "DEPTH"
  | "NODE_COUNT"
  | "OBJECT_KEYS"
  | "ARRAY_LENGTH"
  | "HISTORY_RECORDS"
  | "HISTORY_BYTES"
  | "CHAIN_ID_BYTES";

export type AuditLimitResult =
  | {
      readonly status: "WITHIN_LIMITS";
      readonly bytes: number;
      readonly nodes: number;
    }
  | {
      readonly status: "LIMIT_EXCEEDED";
      readonly code: AuditLimitCode;
    };

class LimitViolation extends Error {
  constructor(
    readonly code: AuditLimitCode
  ) {
    super(code);
  }
}

function fail(
  code: AuditLimitCode
): never {
  throw new LimitViolation(code);
}

function rejected(
  code: AuditLimitCode
): AuditLimitResult {
  return Object.freeze({
    status: "LIMIT_EXCEEDED",
    code
  });
}

function accepted(
  bytes: number,
  nodes: number
): AuditLimitResult {
  return Object.freeze({
    status: "WITHIN_LIMITS",
    bytes,
    nodes
  });
}

export function validAuditRuntimeLimits(
  limits: AuditRuntimeLimits
): boolean {
  try {
    if (
      limits === null ||
      typeof limits !== "object" ||
      types.isProxy(limits)
    ) {
      return false;
    }

    const expected = Object.keys(
      DEFAULT_AUDIT_RUNTIME_LIMITS
    );

    const actual = Reflect.ownKeys(limits);

    if (actual.length !== expected.length) {
      return false;
    }

    for (const key of expected) {
      const descriptor =
        Object.getOwnPropertyDescriptor(
          limits,
          key
        );

      if (
        !descriptor ||
        !("value" in descriptor) ||
        !Number.isSafeInteger(descriptor.value) ||
        descriptor.value <= 0
      ) {
        return false;
      }
    }

    return (
      limits.maxDepth <= 128 &&
      limits.maxStringBytes <= limits.maxRecordBytes &&
      limits.maxRecordBytes <= limits.maxHistoryBytes
    );
  } catch {
    return false;
  }
}

interface Measurement {
  bytes: number;
  nodes: number;
}

function measureRecord(
  input: unknown,
  limits: AuditRuntimeLimits
): Measurement {
  const ancestors = new WeakSet<object>();

  let bytes = 0;
  let nodes = 0;

  function addBytes(
    amount: number
  ): void {
    bytes += amount;

    if (bytes > limits.maxRecordBytes) {
      fail("RECORD_BYTES");
    }
  }

  function measureString(
    value: string
  ): void {
    if (
      value.length > limits.maxStringBytes ||
      Buffer.byteLength(value, "utf8") >
        limits.maxStringBytes
    ) {
      fail("STRING_BYTES");
    }

    addBytes(
      Buffer.byteLength(
        JSON.stringify(value),
        "utf8"
      )
    );
  }

  function visit(
    value: unknown,
    depth: number
  ): void {
    if (depth > limits.maxDepth) {
      fail("DEPTH");
    }

    nodes++;

    if (nodes > limits.maxNodes) {
      fail("NODE_COUNT");
    }

    if (value === null) {
      addBytes(4);
      return;
    }

    if (typeof value === "boolean") {
      addBytes(value ? 4 : 5);
      return;
    }

    if (typeof value === "string") {
      measureString(value);
      return;
    }

    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        fail("INVALID_VALUE");
      }

      addBytes(
        Buffer.byteLength(
          JSON.stringify(value),
          "utf8"
        )
      );

      return;
    }

    if (typeof value !== "object") {
      fail("INVALID_VALUE");
    }

    if (types.isProxy(value)) {
      fail("UNSUPPORTED_OBJECT");
    }

    if (ancestors.has(value)) {
      fail("CIRCULAR_REFERENCE");
    }

    ancestors.add(value);

    try {
      if (Array.isArray(value)) {
        if (
          value.length > limits.maxArrayLength
        ) {
          fail("ARRAY_LENGTH");
        }

        if (
          Reflect.ownKeys(value).length !==
          value.length + 1
        ) {
          fail("UNSUPPORTED_OBJECT");
        }

        addBytes(2);

        for (
          let index = 0;
          index < value.length;
          index++
        ) {
          const descriptor =
            Object.getOwnPropertyDescriptor(
              value,
              String(index)
            );

          if (
            !descriptor ||
            !descriptor.enumerable ||
            !("value" in descriptor)
          ) {
            fail("UNSUPPORTED_OBJECT");
          }

          if (index > 0) {
            addBytes(1);
          }

          visit(
            descriptor.value,
            depth + 1
          );
        }

        return;
      }

      const prototype =
        Object.getPrototypeOf(value);

      if (
        prototype !== Object.prototype &&
        prototype !== null
      ) {
        fail("UNSUPPORTED_OBJECT");
      }

      const keys = Reflect.ownKeys(value);

      if (
        keys.length > limits.maxObjectKeys
      ) {
        fail("OBJECT_KEYS");
      }

      addBytes(2);

      for (
        let index = 0;
        index < keys.length;
        index++
      ) {
        const key = keys[index];

        if (typeof key !== "string") {
          fail("UNSUPPORTED_OBJECT");
        }

        const descriptor =
          Object.getOwnPropertyDescriptor(
            value,
            key
          );

        if (
          !descriptor ||
          !descriptor.enumerable ||
          !("value" in descriptor)
        ) {
          fail("UNSUPPORTED_OBJECT");
        }

        if (index > 0) {
          addBytes(1);
        }

        measureString(key);
        addBytes(1);

        visit(
          descriptor.value,
          depth + 1
        );
      }
    } finally {
      ancestors.delete(value);
    }
  }

  visit(input, 0);

  return {
    bytes,
    nodes
  };
}

export function checkAuditRecordLimits(
  input: unknown,
  limits: AuditRuntimeLimits =
    DEFAULT_AUDIT_RUNTIME_LIMITS
): AuditLimitResult {
  try {
    if (!validAuditRuntimeLimits(limits)) {
      return rejected("INVALID_LIMITS");
    }

    const measured = measureRecord(
      input,
      limits
    );

    return accepted(
      measured.bytes,
      measured.nodes
    );
  } catch (error) {
    return rejected(
      error instanceof LimitViolation
        ? error.code
        : "INVALID_VALUE"
    );
  }
}

export function checkAuditHistoryLimits(
  records: readonly unknown[],
  limits: AuditRuntimeLimits =
    DEFAULT_AUDIT_RUNTIME_LIMITS
): AuditLimitResult {
  try {
    if (!validAuditRuntimeLimits(limits)) {
      return rejected("INVALID_LIMITS");
    }

    if (
      !Array.isArray(records) ||
      types.isProxy(records)
    ) {
      return rejected("INVALID_VALUE");
    }

    if (
      records.length > limits.maxHistoryRecords
    ) {
      return rejected("HISTORY_RECORDS");
    }

    if (
      Reflect.ownKeys(records).length !==
      records.length + 1
    ) {
      return rejected("UNSUPPORTED_OBJECT");
    }

    let bytes = 2;
    let nodes = 0;

    for (
      let index = 0;
      index < records.length;
      index++
    ) {
      const descriptor =
        Object.getOwnPropertyDescriptor(
          records,
          String(index)
        );

      if (
        !descriptor ||
        !descriptor.enumerable ||
        !("value" in descriptor)
      ) {
        return rejected("UNSUPPORTED_OBJECT");
      }

      const measured = measureRecord(
        descriptor.value,
        limits
      );

      bytes += measured.bytes;

      if (index > 0) {
        bytes++;
      }

      nodes += measured.nodes;

      if (bytes > limits.maxHistoryBytes) {
        return rejected("HISTORY_BYTES");
      }
    }

    return accepted(bytes, nodes);
  } catch (error) {
    return rejected(
      error instanceof LimitViolation
        ? error.code
        : "INVALID_VALUE"
    );
  }
}

export function checkAuditChainId(
  chainId: unknown,
  limits: AuditRuntimeLimits =
    DEFAULT_AUDIT_RUNTIME_LIMITS
): AuditLimitResult {
  try {
    if (!validAuditRuntimeLimits(limits)) {
      return rejected("INVALID_LIMITS");
    }

    if (typeof chainId !== "string") {
      return rejected("INVALID_VALUE");
    }

    if (
      chainId.length > limits.maxChainIdBytes
    ) {
      return rejected("CHAIN_ID_BYTES");
    }

    const bytes = Buffer.byteLength(
      chainId,
      "utf8"
    );

    if (bytes > limits.maxChainIdBytes) {
      return rejected("CHAIN_ID_BYTES");
    }

    if (
      chainId.trim().length === 0 ||
      chainId.includes("\u0000")
    ) {
      return rejected("INVALID_VALUE");
    }

    return accepted(bytes, 1);
  } catch {
    return rejected("INVALID_VALUE");
  }
}
