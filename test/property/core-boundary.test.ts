import { describe, it, expect } from "vitest";
import { attachCoreDigest, type UnsignedCoreEnvelope } from "../../src/core/contract/core-digest";

import {
  validateCoreBoundary
} from "../../src/core/contract/core-boundary";

import {
  CORE_OUTPUT_CONTRACT,
  CORE_OUTPUT_VERSION,
  CoreOutputStatus,
  asCoreEvaluationId,
  asCoreAuditRef,
  asCoreEvidenceRef,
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
          asCoreEvidenceRef("synthetic-evidence-001")
        ],
        confidence: {
          status: "ESTABLISHED",
          basis: "EVIDENCE"
        }
      }
    ],
    auditRef: asCoreAuditRef("synthetic-audit-001"),
    limitations: ["Synthetic test fixture"],
    generatedAt: "2026-01-01T00:00:00.000Z",
    ...overrides
  });
}

function malformed(
  overrides: Record<string, unknown>
): CoreOutputEnvelope {
  return {
    ...fixture(),
    ...overrides
  } as unknown as CoreOutputEnvelope;
}

describe("core boundary conformance", () => {
  it("accepts a structurally valid envelope", () => {
    const envelope = fixture();

    expect(validateCoreBoundary(envelope)).toEqual({
      status: "VALID",
      envelope
    });
  });

  it("preserves explicit invalid status", () => {
    const result = validateCoreBoundary(
      fixture({
        status: CoreOutputStatus.INVALID
      })
    );

    expect(result).toEqual({
      status: "INVALID",
      failures: ["INVALID_CORE"]
    });
  });

  it("preserves indeterminate status", () => {
    const result = validateCoreBoundary(
      fixture({
        status: CoreOutputStatus.INDETERMINATE
      })
    );

    expect(result).toEqual({
      status: "INDETERMINATE",
      failures: ["INDETERMINATE_CORE"]
    });
  });

  it("rejects unknown status", () => {
    expect(
      validateCoreBoundary(
        malformed({ status: "UNKNOWN" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["UNKNOWN_CORE_STATUS"]
    });
  });

  it("rejects an unsupported contract", () => {
    expect(
      validateCoreBoundary(
        malformed({ contract: "OTHER_CONTRACT" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["WRONG_CONTRACT"]
    });
  });

  it("rejects an unsupported version", () => {
    expect(
      validateCoreBoundary(
        malformed({ contractVersion: "9.0.0" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["UNSUPPORTED_VERSION"]
    });
  });

  it("rejects malformed timestamps", () => {
    expect(
      validateCoreBoundary(
        malformed({ generatedAt: "invalid-date" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_TIMESTAMP"]
    });
  });

  it("rejects missing digests", () => {
    expect(
      validateCoreBoundary(
        malformed({ digest: "" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["EMPTY_DIGEST"]
    });
  });

  it("rejects missing audit references", () => {
    expect(
      validateCoreBoundary(
        malformed({ auditRef: "" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["EMPTY_AUDIT_REF"]
    });
  });

  it("rejects missing evaluation identifiers", () => {
    expect(
      validateCoreBoundary(
        malformed({ evaluationId: "" })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ENVELOPE"]
    });
  });

  it("rejects malformed limitations", () => {
    expect(
      validateCoreBoundary(
        malformed({ limitations: [42] })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ENVELOPE"]
    });
  });

  it("rejects malformed assertion identifiers", () => {
    expect(
      validateCoreBoundary(
        malformed({
          assertions: [
            {
              id: "",
              statement: "Synthetic observation"
            }
          ]
        })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ASSERTION"]
    });
  });

  it("rejects null assertion entries", () => {
    expect(
      validateCoreBoundary(
        malformed({ assertions: [null] })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ASSERTION"]
    });
  });

  it("rejects missing assertion arrays", () => {
    expect(
      validateCoreBoundary(
        malformed({ assertions: undefined })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ASSERTION"]
    });
  });

  it("rejects null envelopes without throwing", () => {
    expect(
      validateCoreBoundary(
        null as unknown as CoreOutputEnvelope
      )
    ).toEqual({
      status: "INVALID",
      failures: ["MALFORMED_ENVELOPE"]
    });
  });

  it("collects multiple structural failures", () => {
    const result = validateCoreBoundary(
      malformed({
        digest: "",
        auditRef: "",
        generatedAt: "invalid"
      })
    );

    expect(result).toEqual({
      status: "INVALID",
      failures: [
        "MALFORMED_TIMESTAMP",
        "EMPTY_DIGEST",
        "EMPTY_AUDIT_REF"
      ]
    });
  });

  it("rejects malformed indeterminate envelopes", () => {
    expect(
      validateCoreBoundary(
        malformed({
          status: CoreOutputStatus.INDETERMINATE,
          digest: ""
        })
      )
    ).toEqual({
      status: "INVALID",
      failures: ["EMPTY_DIGEST"]
    });
  });
});

 describe("digest enforcement", () => {
  it("rejects changed payload", () => {
    expect(validateCoreBoundary(malformed({ limitations: ["changed"] }))).toEqual({status:"INVALID",failures:["DIGEST_MISMATCH"]});
  });
  it("rejects malformed digest", () => {
    expect(validateCoreBoundary(malformed({ digest:"abc" }))).toEqual({status:"INVALID",failures:["MALFORMED_DIGEST"]});
  });
});
