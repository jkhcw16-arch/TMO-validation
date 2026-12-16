import { describe, it, expect } from "vitest";

import {
  isCoreAssertion,
  isCoreConfidence,
  validateCoreAssertions
} from "../../src/core/contract/core-assertion";

import {
  asCoreEvidenceRef,
  asCoreExplanationRef,
  type CoreAssertion
} from "../../src/core/contract/core-output.types";

function fixture(
  overrides: Partial<CoreAssertion> = {}
): CoreAssertion {
  return {
    id: "synthetic-001",
    kind: "OBSERVATION",
    statement: "Synthetic reference observation",
    evidence: [
      asCoreEvidenceRef("evidence-001")
    ],
    confidence: {
      status: "ESTABLISHED",
      basis: "EVIDENCE"
    },
    ...overrides
  };
}

describe("core assertion schema", () => {
  it("accepts a valid assertion", () => {
    expect(isCoreAssertion(fixture())).toBe(true);
  });

  it("accepts all defined assertion kinds", () => {
    for (const kind of [
      "OBSERVATION",
      "RELATION",
      "TEMPORAL_CHANGE",
      "CONTEXTUAL_CONDITION",
      "UNCERTAINTY"
    ] as const) {
      expect(
        isCoreAssertion(fixture({ kind }))
      ).toBe(true);
    }
  });

  it("rejects unknown assertion kinds", () => {
    expect(
      isCoreAssertion({
        ...fixture(),
        kind: "UNKNOWN"
      })
    ).toBe(false);
  });

  it("rejects empty assertion identities", () => {
    for (const id of ["", " ", "\t"]) {
      expect(
        isCoreAssertion(fixture({ id }))
      ).toBe(false);
    }
  });

  it("rejects empty statements", () => {
    expect(
      isCoreAssertion(
        fixture({ statement: " " })
      )
    ).toBe(false);
  });

  it("rejects missing required properties", () => {
    const { confidence, ...remaining } = fixture();

    expect(confidence).toBeDefined();
    expect(isCoreAssertion(remaining)).toBe(false);
  });

  it("rejects unknown assertion properties", () => {
    expect(
      isCoreAssertion({
        ...fixture(),
        extra: true
      })
    ).toBe(false);
  });

  it("accepts valid explanation references", () => {
    expect(
      isCoreAssertion(
        fixture({
          explanation:
            asCoreExplanationRef("explanation-001")
        })
      )
    ).toBe(true);
  });

  it("rejects malformed explanation references", () => {
    for (const explanation of [
      "",
      " ",
      null,
      undefined,
      42
    ]) {
      expect(
        isCoreAssertion({
          ...fixture(),
          explanation
        })
      ).toBe(false);
    }
  });

  it("accepts structurally empty evidence arrays", () => {
    expect(
      isCoreAssertion(
        fixture({ evidence: [] })
      )
    ).toBe(true);
  });

  it("rejects malformed evidence references", () => {
    for (const evidence of [
      [""],
      [" "],
      [null],
      [42],
      [{}],
      "evidence-001",
      null
    ]) {
      expect(
        isCoreAssertion({
          ...fixture(),
          evidence
        })
      ).toBe(false);
    }
  });

  it("rejects sparse evidence arrays", () => {
    expect(
      isCoreAssertion({
        ...fixture(),
        evidence: new Array(3)
      })
    ).toBe(false);
  });

  it("rejects evidence array extra properties", () => {
    const evidence = Object.assign(
      ["evidence-001"],
      { extra: true }
    );

    expect(
      isCoreAssertion({
        ...fixture(),
        evidence
      })
    ).toBe(false);
  });

  it("accepts established confidence", () => {
    for (const basis of [
      "EVIDENCE",
      "DERIVED"
    ]) {
      expect(
        isCoreConfidence({
          status: "ESTABLISHED",
          basis
        })
      ).toBe(true);
    }
  });

  it("accepts limited confidence", () => {
    expect(
      isCoreConfidence({
        status: "LIMITED",
        reason: "Synthetic limitation"
      })
    ).toBe(true);
  });

  it("accepts undetermined confidence", () => {
    expect(
      isCoreConfidence({
        status: "UNDETERMINED",
        reason: "Insufficient synthetic information"
      })
    ).toBe(true);
  });

  it("rejects unknown confidence status", () => {
    expect(
      isCoreConfidence({
        status: "UNKNOWN"
      })
    ).toBe(false);
  });

  it("rejects invalid established confidence basis", () => {
    expect(
      isCoreConfidence({
        status: "ESTABLISHED",
        basis: "ASSUMED"
      })
    ).toBe(false);
  });

  it("rejects missing or empty confidence reasons", () => {
    for (const status of [
      "LIMITED",
      "UNDETERMINED"
    ]) {
      for (const reason of [
        "",
        " ",
        null,
        undefined
      ]) {
        expect(
          isCoreConfidence({
            status,
            reason
          })
        ).toBe(false);
      }

      expect(
        isCoreConfidence({ status })
      ).toBe(false);
    }
  });

  it("rejects incompatible confidence properties", () => {
    expect(
      isCoreConfidence({
        status: "ESTABLISHED",
        basis: "EVIDENCE",
        reason: "Unexpected"
      })
    ).toBe(false);

    expect(
      isCoreConfidence({
        status: "LIMITED",
        reason: "Synthetic limitation",
        basis: "EVIDENCE"
      })
    ).toBe(false);
  });

  it("rejects getters without executing them", () => {
    let executed = false;

    const assertion = fixture();

    Object.defineProperty(assertion, "statement", {
      enumerable: true,
      get() {
        executed = true;
        return "Unexpected";
      }
    });

    expect(isCoreAssertion(assertion)).toBe(false);
    expect(executed).toBe(false);
  });

  it("rejects symbol properties", () => {
    expect(
      isCoreAssertion({
        ...fixture(),
        [Symbol("extra")]: true
      })
    ).toBe(false);
  });

  it("rejects non-enumerable properties", () => {
    const assertion = fixture();

    Object.defineProperty(assertion, "id", {
      enumerable: false
    });

    expect(isCoreAssertion(assertion)).toBe(false);
  });

  it("rejects malformed assertion objects", () => {
    for (const value of [
      null,
      undefined,
      [],
      {},
      42,
      "assertion",
      new Date()
    ]) {
      expect(isCoreAssertion(value)).toBe(false);
    }
  });
});

describe("core assertion collection invariants", () => {
  it("accepts unique assertion identities", () => {
    expect(
      validateCoreAssertions([
        fixture({ id: "synthetic-001" }),
        fixture({ id: "synthetic-002" })
      ])
    ).toBe(true);
  });

  it("rejects duplicate assertion identities", () => {
    expect(
      validateCoreAssertions([
        fixture(),
        fixture()
      ])
    ).toBe(false);
  });

  it("rejects whitespace-equivalent identities", () => {
    expect(
      validateCoreAssertions([
        fixture({ id: "synthetic-001" }),
        fixture({ id: " synthetic-001 " })
      ])
    ).toBe(false);
  });

  it("accepts an empty assertion collection", () => {
    expect(
      validateCoreAssertions([])
    ).toBe(true);
  });

  it("rejects malformed assertion collections", () => {
    for (const value of [
      null,
      undefined,
      {},
      "assertions",
      new Array(3),
      [fixture(), null]
    ]) {
      expect(
        validateCoreAssertions(value)
      ).toBe(false);
    }
  });

  it("preserves validity through JSON round trips", () => {
    const assertions = [
      fixture({ id: "synthetic-001" }),
      fixture({ id: "synthetic-002" })
    ];

    const restored = JSON.parse(
      JSON.stringify(assertions)
    );

    expect(
      validateCoreAssertions(restored)
    ).toBe(true);
  });
});
