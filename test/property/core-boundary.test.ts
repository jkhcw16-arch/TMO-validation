import { describe, it, expect } from "vitest";

import {
  validateCoreBoundary
} from "../../src/core/contract/core-boundary";

import {
  attachCoreDigest,
  type UnsignedCoreEnvelope
} from "../../src/core/contract/core-digest";

import {
  CORE_OUTPUT_CONTRACT,
  CORE_OUTPUT_VERSION,
  CoreOutputStatus,
  asCoreEvaluationId,
  asCoreEvidenceRef,
  asCoreAuditRef,
  asCoreDigest,
  type CoreOutputEnvelope
} from "../../src/core/contract/core-output.types";

function fixture(
  overrides: Partial<UnsignedCoreEnvelope> = {}
): CoreOutputEnvelope {
  return attachCoreDigest({
    contract: CORE_OUTPUT_CONTRACT,
    contractVersion: CORE_OUTPUT_VERSION,
    evaluationId: asCoreEvaluationId("synthetic-001"),
    status: CoreOutputStatus.VALID,
    assertions: [
      {
        id: "assertion-001",
        kind: "OBSERVATION",
        statement: "Synthetic reference observation",
        evidence: [
          asCoreEvidenceRef("evidence-001")
        ],
        confidence: {
          status: "ESTABLISHED",
          basis: "EVIDENCE"
        }
      }
    ],
    auditRef: asCoreAuditRef("audit-001"),
    limitations: ["Synthetic fixture"],
    generatedAt: "2026-01-01T00:00:00.000Z",
    ...overrides
  });
}

function expectInvalid(
  value: unknown,
  failure: string
): void {
  const result = validateCoreBoundary(
    value as CoreOutputEnvelope
  );

  expect(result.status).toBe("INVALID");

  if (result.status === "INVALID") {
    expect(result.failures).toContain(failure);
  }
}

describe("core boundary validation", () => {
  it("accepts a valid digest-bound envelope", () => {
    const envelope = fixture();

    expect(validateCoreBoundary(envelope)).toEqual({
      status: "VALID",
      envelope
    });
  });

  it("rejects explicitly invalid core status", () => {
    expectInvalid(
      fixture({
        status: CoreOutputStatus.INVALID
      }),
      "INVALID_CORE"
    );
  });

  it("preserves indeterminate core status", () => {
    expect(
      validateCoreBoundary(
        fixture({
          status: CoreOutputStatus.INDETERMINATE
        })
      )
    ).toEqual({
      status: "INDETERMINATE",
      failures: ["INDETERMINATE_CORE"]
    });
  });

  it("rejects unknown core status", () => {
    expectInvalid(
      {
        ...fixture(),
        status: "UNKNOWN"
      },
      "UNKNOWN_CORE_STATUS"
    );
  });

  it("rejects incorrect contract identity", () => {
    expectInvalid(
      {
        ...fixture(),
        contract: "WRONG_CONTRACT"
      },
      "WRONG_CONTRACT"
    );
  });

  it("rejects unsupported contract versions", () => {
    expectInvalid(
      {
        ...fixture(),
        contractVersion: "0.0.0"
      },
      "UNSUPPORTED_VERSION"
    );
  });

  it("rejects malformed timestamps", () => {
    expectInvalid(
      {
        ...fixture(),
        generatedAt: "not-a-date"
      },
      "MALFORMED_TIMESTAMP"
    );
  });

  it("rejects empty digests", () => {
    expectInvalid(
      {
        ...fixture(),
        digest: ""
      },
      "EMPTY_DIGEST"
    );
  });

  it("rejects empty audit references", () => {
    expectInvalid(
      {
        ...fixture(),
        auditRef: ""
      },
      "EMPTY_AUDIT_REF"
    );
  });

  it("rejects empty evaluation identifiers", () => {
    expectInvalid(
      {
        ...fixture(),
        evaluationId: ""
      },
      "MALFORMED_ENVELOPE"
    );
  });

  it("rejects malformed limitations", () => {
    expectInvalid(
      {
        ...fixture(),
        limitations: [42]
      },
      "MALFORMED_ENVELOPE"
    );
  });

  it("rejects malformed assertion identities", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          id: ""
        }))
      },
      "MALFORMED_ASSERTION"
    );
  });

  it("rejects null assertions", () => {
    expectInvalid(
      {
        ...fixture(),
        assertions: [null]
      },
      "MALFORMED_ASSERTION"
    );
  });

  it("rejects missing assertion collections", () => {
    const {
      assertions,
      ...remaining
    } = fixture();

    expect(assertions).toBeDefined();

    expectInvalid(
      remaining,
      "MALFORMED_ENVELOPE"
    );
  });

  it("rejects null envelopes", () => {
    expectInvalid(
      null,
      "MALFORMED_ENVELOPE"
    );
  });

  it("reports multiple validation failures", () => {
    const result = validateCoreBoundary({
      ...fixture(),
      generatedAt: "invalid",
      auditRef: "",
      digest: ""
    } as CoreOutputEnvelope);

    expect(result.status).toBe("INVALID");

    if (result.status === "INVALID") {
      expect(result.failures).toEqual(
        expect.arrayContaining([
          "MALFORMED_TIMESTAMP",
          "EMPTY_AUDIT_REF",
          "EMPTY_DIGEST"
        ])
      );
    }
  });

  it("rejects malformed indeterminate envelopes", () => {
    expectInvalid(
      {
        ...fixture({
          status: CoreOutputStatus.INDETERMINATE
        }),
        generatedAt: "invalid"
      },
      "MALFORMED_TIMESTAMP"
    );
  });
});

describe("integrated core digest enforcement", () => {
  it("rejects malformed digest formats", () => {
    for (const digest of [
      "abc",
      "A".repeat(64),
      "g".repeat(64),
      "a".repeat(63),
      "a".repeat(65)
    ]) {
      expectInvalid(
        {
          ...fixture(),
          digest
        },
        "MALFORMED_DIGEST"
      );
    }
  });

  it("rejects incorrect SHA-256 digests", () => {
    const envelope = fixture();

    const replacement =
      envelope.digest === "0".repeat(64)
        ? "1".repeat(64)
        : "0".repeat(64);

    expectInvalid(
      {
        ...envelope,
        digest: asCoreDigest(replacement)
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects modified assertion statements", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          statement: "Modified observation"
        }))
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects modified evidence references", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          evidence: [
            asCoreEvidenceRef("modified-evidence")
          ]
        }))
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects modified audit references", () => {
    expectInvalid(
      {
        ...fixture(),
        auditRef: asCoreAuditRef("modified-audit")
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects modified limitations", () => {
    expectInvalid(
      {
        ...fixture(),
        limitations: ["Modified limitation"]
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects modified timestamps", () => {
    expectInvalid(
      {
        ...fixture(),
        generatedAt: "2026-02-01T00:00:00.000Z"
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects unauthenticated status modification", () => {
    expectInvalid(
      {
        ...fixture({
          status: CoreOutputStatus.INDETERMINATE
        }),
        status: CoreOutputStatus.VALID
      },
      "DIGEST_MISMATCH"
    );
  });

  it("rejects tampered indeterminate envelopes", () => {
    expectInvalid(
      {
        ...fixture({
          status: CoreOutputStatus.INDETERMINATE
        }),
        limitations: ["Modified limitation"]
      },
      "DIGEST_MISMATCH"
    );
  });

  it("preserves integrity through JSON round trips", () => {
    const restored = JSON.parse(
      JSON.stringify(fixture())
    );

    expect(
      validateCoreBoundary(restored).status
    ).toBe("VALID");
  });

  it("rejects duplicate assertion identities", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: [
          ...envelope.assertions,
          ...envelope.assertions
        ]
      },
      "MALFORMED_ASSERTION"
    );
  });

  it("rejects unknown assertion kinds", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          kind: "UNKNOWN"
        }))
      },
      "MALFORMED_ASSERTION"
    );
  });

  it("rejects malformed confidence structures", () => {
    const envelope = fixture();

    expectInvalid(
      {
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          confidence: {
            status: "ESTABLISHED",
            basis: "UNKNOWN"
          }
        }))
      },
      "MALFORMED_ASSERTION"
    );
  });

  it("rejects unknown envelope properties", () => {
    expectInvalid(
      {
        ...fixture(),
        extra: true
      },
      "MALFORMED_ENVELOPE"
    );
  });

  it("rejects envelope getters without execution", () => {
    let executed = false;

    const envelope = {
      ...fixture()
    };

    Object.defineProperty(envelope, "auditRef", {
      enumerable: true,
      get() {
        executed = true;
        return "unexpected";
      }
    });

    expectInvalid(
      envelope,
      "MALFORMED_ENVELOPE"
    );

    expect(executed).toBe(false);
  });

  it("rejects sparse limitations arrays", () => {
    expectInvalid(
      {
        ...fixture(),
        limitations: new Array(3)
      },
      "MALFORMED_ENVELOPE"
    );
  });

  it("rejects symbol properties", () => {
    expectInvalid(
      {
        ...fixture(),
        [Symbol("extra")]: true
      },
      "MALFORMED_ENVELOPE"
    );
  });

  it("accepts correctly recomputed synthetic digests", () => {
    const envelope = fixture();

    const updated = attachCoreDigest({
      ...envelope,
      limitations: ["Updated synthetic fixture"]
    });

    expect(updated.digest).not.toBe(
      envelope.digest
    );

    expect(
      validateCoreBoundary(updated).status
    ).toBe("VALID");
  });
});
