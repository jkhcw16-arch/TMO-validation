import { describe, it, expect } from "vitest";

import {
  CORE_DIGEST_SCHEMA,
  isCoreDigest,
  computeCoreDigest,
  attachCoreDigest,
  verifyCoreDigest,
  coreDigestPayload,
  type UnsignedCoreEnvelope
} from "../../src/core/contract/core-digest";

import {
  CORE_OUTPUT_CONTRACT,
  CORE_OUTPUT_VERSION,
  CoreOutputStatus,
  asCoreEvaluationId,
  asCoreAuditRef,
  asCoreEvidenceRef,
  asCoreDigest,
  type CoreOutputEnvelope
} from "../../src/core/contract/core-output.types";

import {
  digest
} from "../../src/validation/canonical";

function fixture(
  overrides: Partial<UnsignedCoreEnvelope> = {}
): UnsignedCoreEnvelope {
  return {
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
  };
}

describe("core digest integrity", () => {
  it("produces a valid SHA-256 digest", () => {
    const hash = computeCoreDigest(fixture());

    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(isCoreDigest(hash)).toBe(true);
  });

  it("produces deterministic digests", () => {
    expect(computeCoreDigest(fixture())).toBe(
      computeCoreDigest(fixture())
    );
  });

  it("normalizes object property order", () => {
    const original = fixture();

    const reordered = Object.fromEntries(
      Object.entries(original).reverse()
    ) as unknown as UnsignedCoreEnvelope;

    expect(computeCoreDigest(reordered)).toBe(
      computeCoreDigest(original)
    );
  });

  it("attaches and verifies a digest", () => {
    const envelope = attachCoreDigest(fixture());

    expect(verifyCoreDigest(envelope)).toBe(true);
    expect(Object.isFrozen(envelope)).toBe(true);
  });

  it("survives JSON serialization", () => {
    const envelope = attachCoreDigest(fixture());

    const restored = JSON.parse(
      JSON.stringify(envelope)
    ) as CoreOutputEnvelope;

    expect(verifyCoreDigest(restored)).toBe(true);
    expect(restored.digest).toBe(envelope.digest);
  });

  it("excludes the digest field from its payload", () => {
    const envelope = attachCoreDigest(fixture());

    const payload = coreDigestPayload(envelope);

    expect(payload).not.toHaveProperty("digest");

    expect(computeCoreDigest(envelope)).toBe(
      envelope.digest
    );
  });

  it("includes the digest schema separator", () => {
    const envelope = fixture();

    expect(computeCoreDigest(envelope)).toBe(
      digest({
        schema: CORE_DIGEST_SCHEMA,
        payload: coreDigestPayload(envelope)
      })
    );

    expect(computeCoreDigest(envelope)).not.toBe(
      digest(coreDigestPayload(envelope))
    );
  });

  it("rejects modified evaluation identifiers", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        evaluationId: asCoreEvaluationId("modified")
      })
    ).toBe(false);
  });

  it("rejects modified status", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        status: CoreOutputStatus.INVALID
      })
    ).toBe(false);
  });

  it("rejects modified assertions", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          statement: "Modified synthetic observation"
        }))
      })
    ).toBe(false);
  });

  it("rejects modified evidence references", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          evidence: [
            asCoreEvidenceRef("modified-evidence")
          ]
        }))
      })
    ).toBe(false);
  });

  it("rejects modified confidence metadata", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        assertions: envelope.assertions.map(a => ({
          ...a,
          confidence: {
            status: "LIMITED" as const,
            reason: "Modified confidence"
          }
        }))
      })
    ).toBe(false);
  });

  it("rejects modified audit references", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        auditRef: asCoreAuditRef("modified-audit")
      })
    ).toBe(false);
  });

  it("rejects modified limitations", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        limitations: ["Modified limitation"]
      })
    ).toBe(false);
  });

  it("rejects modified timestamps", () => {
    const envelope = attachCoreDigest(fixture());

    expect(
      verifyCoreDigest({
        ...envelope,
        generatedAt: "2026-02-01T00:00:00.000Z"
      })
    ).toBe(false);
  });

  it("preserves array ordering", () => {
    const first = fixture({
      limitations: ["first", "second"]
    });

    const second = fixture({
      limitations: ["second", "first"]
    });

    expect(computeCoreDigest(first)).not.toBe(
      computeCoreDigest(second)
    );
  });

  it("rejects an incorrect digest", () => {
    const envelope = attachCoreDigest(fixture());

    const replacement =
      envelope.digest === "0".repeat(64)
        ? "1".repeat(64)
        : "0".repeat(64);

    expect(
      verifyCoreDigest({
        ...envelope,
        digest: asCoreDigest(replacement)
      })
    ).toBe(false);
  });

  it("rejects malformed digest formats", () => {
    const envelope = attachCoreDigest(fixture());

    for (const invalid of [
      "",
      "abc",
      "g".repeat(64),
      "A".repeat(64),
      "a".repeat(63),
      "a".repeat(65),
      null,
      undefined,
      42
    ]) {
      expect(isCoreDigest(invalid)).toBe(false);

      expect(
        verifyCoreDigest({
          ...envelope,
          digest: invalid
        } as unknown as CoreOutputEnvelope)
      ).toBe(false);
    }
  });

  it("rejects null envelopes without throwing", () => {
    expect(
      verifyCoreDigest(
        null as unknown as CoreOutputEnvelope
      )
    ).toBe(false);
  });

  it("verifies a deliberately recomputed digest", () => {
    const original = attachCoreDigest(fixture());

    const modified = attachCoreDigest({
      ...original,
      limitations: ["Recomputed synthetic envelope"]
    });

    expect(modified.digest).not.toBe(original.digest);
    expect(verifyCoreDigest(modified)).toBe(true);
  });
});
