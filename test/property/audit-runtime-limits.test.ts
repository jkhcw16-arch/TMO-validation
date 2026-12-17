
import { describe, expect, it, vi } from "vitest";
import { Buffer } from "node:buffer";

import {
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  validAuditRuntimeLimits,
  checkAuditRecordLimits,
  checkAuditHistoryLimits,
  checkAuditChainId,
  type AuditRuntimeLimits
} from "../../src/validation/audit-runtime-limits";

import {
  canonicalize
} from "../../src/validation/canonical";

function limits(
  overrides: Partial<AuditRuntimeLimits> = {}
): AuditRuntimeLimits {
  return {
    ...DEFAULT_AUDIT_RUNTIME_LIMITS,
    ...overrides
  };
}

describe("audit runtime resource configuration", () => {
  it("provides valid default limits", () => {
    expect(
      validAuditRuntimeLimits(
        DEFAULT_AUDIT_RUNTIME_LIMITS
      )
    ).toBe(true);
  });

  it("freezes default limits", () => {
    expect(
      Object.isFrozen(DEFAULT_AUDIT_RUNTIME_LIMITS)
    ).toBe(true);
  });

  it("rejects zero limits", () => {
    expect(
      validAuditRuntimeLimits(
        limits({ maxNodes: 0 })
      )
    ).toBe(false);
  });

  it("rejects negative limits", () => {
    expect(
      validAuditRuntimeLimits(
        limits({ maxDepth: -1 })
      )
    ).toBe(false);
  });

  it("rejects fractional limits", () => {
    expect(
      validAuditRuntimeLimits(
        limits({ maxHistoryRecords: 1.5 })
      )
    ).toBe(false);
  });

  it("rejects non-finite limits", () => {
    for (const value of [
      NaN,
      Infinity,
      -Infinity
    ]) {
      expect(
        validAuditRuntimeLimits(
          limits({ maxNodes: value })
        )
      ).toBe(false);
    }
  });

  it("rejects excessive configured depth", () => {
    expect(
      validAuditRuntimeLimits(
        limits({ maxDepth: 129 })
      )
    ).toBe(false);
  });

  it("rejects inconsistent byte budgets", () => {
    expect(
      validAuditRuntimeLimits(
        limits({
          maxStringBytes: 100,
          maxRecordBytes: 50
        })
      )
    ).toBe(false);

    expect(
      validAuditRuntimeLimits(
        limits({
          maxStringBytes: 10,
          maxRecordBytes: 100,
          maxHistoryBytes: 50
        })
      )
    ).toBe(false);
  });

  it("rejects additional configuration fields", () => {
    expect(
      validAuditRuntimeLimits({
        ...limits(),
        unexpected: true
      } as AuditRuntimeLimits)
    ).toBe(false);
  });

  it("rejects configuration accessors without invoking them", () => {
    const getter = vi.fn(() => 100);
    const configuration = limits();

    Object.defineProperty(
      configuration,
      "maxNodes",
      {
        get: getter,
        enumerable: true
      }
    );

    expect(
      validAuditRuntimeLimits(configuration)
    ).toBe(false);

    expect(getter).not.toHaveBeenCalled();
  });
});

describe("audit record resource limits", () => {
  it("accepts ordinary JSON-compatible records", () => {
    expect(
      checkAuditRecordLimits({
        value: 10,
        status: "INDETERMINATE",
        limitations: ["Verification pending"]
      }).status
    ).toBe("WITHIN_LIMITS");
  });

  it("matches canonical UTF-8 byte length", () => {
    const input = {
      z: [null, true, false, -0, 12.5],
      a: "Unicode: \u00e9 \u{1F600}",
      escaped: "\n\t\"\\"
    };

    const result = checkAuditRecordLimits(input);

    expect(result.status).toBe("WITHIN_LIMITS");

    if (result.status !== "WITHIN_LIMITS") {
      throw new Error(result.code);
    }

    expect(result.bytes).toBe(
      Buffer.byteLength(
        canonicalize(input),
        "utf8"
      )
    );
  });

  it("accepts an exact record byte boundary", () => {
    expect(
      checkAuditRecordLimits(
        "12345678",
        limits({
          maxStringBytes: 8,
          maxRecordBytes: 10
        })
      )
    ).toEqual({
      status: "WITHIN_LIMITS",
      bytes: 10,
      nodes: 1
    });
  });

  it("rejects excessive serialized record bytes", () => {
    expect(
      checkAuditRecordLimits(
        "12345678",
        limits({
          maxStringBytes: 8,
          maxRecordBytes: 9
        })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "RECORD_BYTES"
    });
  });

  it("rejects excessive individual string bytes", () => {
    expect(
      checkAuditRecordLimits(
        "12345",
        limits({ maxStringBytes: 4 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "STRING_BYTES"
    });
  });

  it("measures multibyte strings correctly", () => {
    expect(
      checkAuditRecordLimits(
        "\u{1F600}",
        limits({ maxStringBytes: 3 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "STRING_BYTES"
    });
  });

  it("accounts for escaped string expansion", () => {
    expect(
      checkAuditRecordLimits("\n")
    ).toEqual({
      status: "WITHIN_LIMITS",
      bytes: 4,
      nodes: 1
    });
  });

  it("accepts the exact nesting depth boundary", () => {
    expect(
      checkAuditRecordLimits(
        { a: { b: 1 } },
        limits({ maxDepth: 2 })
      ).status
    ).toBe("WITHIN_LIMITS");
  });

  it("rejects excessive nesting depth", () => {
    expect(
      checkAuditRecordLimits(
        { a: { b: { c: 1 } } },
        limits({ maxDepth: 2 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "DEPTH"
    });
  });

  it("rejects excessive node counts", () => {
    expect(
      checkAuditRecordLimits(
        [1, 2, 3],
        limits({ maxNodes: 3 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "NODE_COUNT"
    });
  });

  it("rejects excessive object properties", () => {
    expect(
      checkAuditRecordLimits(
        { a: 1, b: 2, c: 3 },
        limits({ maxObjectKeys: 2 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "OBJECT_KEYS"
    });
  });

  it("rejects excessive array length", () => {
    expect(
      checkAuditRecordLimits(
        [1, 2, 3],
        limits({ maxArrayLength: 2 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "ARRAY_LENGTH"
    });
  });

  it("rejects circular references", () => {
    const input: Record<string, unknown> = {};

    input.self = input;

    expect(
      checkAuditRecordLimits(input)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "CIRCULAR_REFERENCE"
    });
  });

  it("permits non-circular shared references", () => {
    const shared = { value: 1 };

    expect(
      checkAuditRecordLimits({
        first: shared,
        second: shared
      }).status
    ).toBe("WITHIN_LIMITS");
  });

  it("rejects accessors without invoking them", () => {
    const getter = vi.fn(() => 10);

    const input = Object.defineProperty(
      {},
      "value",
      {
        get: getter,
        enumerable: true
      }
    );

    expect(
      checkAuditRecordLimits(input)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });

    expect(getter).not.toHaveBeenCalled();
  });

  it("rejects proxies without invoking traps", () => {
    const ownKeys = vi.fn(() => ["value"]);

    const input = new Proxy(
      { value: 10 },
      { ownKeys }
    );

    expect(
      checkAuditRecordLimits(input)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });

    expect(ownKeys).not.toHaveBeenCalled();
  });

  it("rejects sparse arrays", () => {
    const input = new Array(3);

    expect(
      checkAuditRecordLimits(input)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });
  });

  it("rejects symbol properties", () => {
    const input = {
      value: 10,
      [Symbol("hidden")]: 20
    };

    expect(
      checkAuditRecordLimits(input)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });
  });

  it("rejects unsupported object types", () => {
    for (const input of [
      new Date(),
      new Map(),
      new Set(),
      new Uint8Array(4)
    ]) {
      expect(
        checkAuditRecordLimits(input)
      ).toEqual({
        status: "LIMIT_EXCEEDED",
        code: "UNSUPPORTED_OBJECT"
      });
    }
  });

  it("rejects unsupported primitive values", () => {
    for (const input of [
      undefined,
      NaN,
      Infinity,
      -Infinity,
      BigInt(10),
      Symbol("value"),
      () => 10
    ]) {
      expect(
        checkAuditRecordLimits(input)
      ).toEqual({
        status: "LIMIT_EXCEEDED",
        code: "INVALID_VALUE"
      });
    }
  });
});

describe("audit historical resource limits", () => {
  it("accepts bounded historical records", () => {
    const records = [
      { value: 10 },
      { value: 20 }
    ];

    const result = checkAuditHistoryLimits(
      records
    );

    expect(result.status).toBe("WITHIN_LIMITS");

    if (result.status !== "WITHIN_LIMITS") {
      throw new Error(result.code);
    }

    expect(result.bytes).toBe(
      Buffer.byteLength(
        canonicalize(records),
        "utf8"
      )
    );
  });

  it("rejects excessive historical record count", () => {
    expect(
      checkAuditHistoryLimits(
        [1, 2, 3],
        limits({ maxHistoryRecords: 2 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "HISTORY_RECORDS"
    });
  });

  it("rejects excessive aggregate history bytes", () => {
    expect(
      checkAuditHistoryLimits(
        ["12345678", "12345678"],
        limits({
          maxStringBytes: 8,
          maxRecordBytes: 10,
          maxHistoryBytes: 20
        })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "HISTORY_BYTES"
    });
  });

  it("enforces individual limits inside history", () => {
    expect(
      checkAuditHistoryLimits(
        ["12345"],
        limits({ maxStringBytes: 4 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "STRING_BYTES"
    });
  });

  it("rejects sparse historical arrays", () => {
    expect(
      checkAuditHistoryLimits(new Array(2))
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });
  });

  it("rejects historical accessors without invoking them", () => {
    const getter = vi.fn(() => ({ value: 1 }));
    const records = [null];

    Object.defineProperty(records, "0", {
      get: getter,
      enumerable: true
    });

    expect(
      checkAuditHistoryLimits(records)
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "UNSUPPORTED_OBJECT"
    });

    expect(getter).not.toHaveBeenCalled();
  });
});

describe("audit chain identifier limits", () => {
  it("accepts a valid chain identifier", () => {
    expect(
      checkAuditChainId("synthetic-chain")
    ).toEqual({
      status: "WITHIN_LIMITS",
      bytes: 15,
      nodes: 1
    });
  });

  it("rejects empty or whitespace identifiers", () => {
    for (const input of ["", " ", "\t\n"]) {
      expect(
        checkAuditChainId(input)
      ).toEqual({
        status: "LIMIT_EXCEEDED",
        code: "INVALID_VALUE"
      });
    }
  });

  it("rejects null characters", () => {
    expect(
      checkAuditChainId("chain\u0000id")
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "INVALID_VALUE"
    });
  });

  it("rejects oversized identifiers", () => {
    expect(
      checkAuditChainId(
        "12345",
        limits({ maxChainIdBytes: 4 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "CHAIN_ID_BYTES"
    });
  });

  it("enforces UTF-8 identifier byte limits", () => {
    expect(
      checkAuditChainId(
        "\u{1F600}",
        limits({ maxChainIdBytes: 3 })
      )
    ).toEqual({
      status: "LIMIT_EXCEEDED",
      code: "CHAIN_ID_BYTES"
    });
  });

  it("returns immutable validation results", () => {
    expect(
      Object.isFrozen(
        checkAuditChainId("synthetic")
      )
    ).toBe(true);

    expect(
      Object.isFrozen(
        checkAuditChainId("")
      )
    ).toBe(true);
  });
});
