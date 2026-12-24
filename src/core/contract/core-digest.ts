import { timingSafeEqual } from "node:crypto";

import { digest } from "../../validation/canonical.js";

import {
  asCoreDigest,
  type CoreDigest,
  type CoreOutputEnvelope
} from "./core-output.types.js";

export const CORE_DIGEST_ALGORITHM = "SHA-256" as const;

export const CORE_DIGEST_SCHEMA =
  "TMO_CORE_DIGEST_V1" as const;

export type UnsignedCoreEnvelope =
  Omit<CoreOutputEnvelope, "digest">;

export function isCoreDigest(
  value: unknown
): value is CoreDigest {
  return (
    typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value)
  );
}

export function coreDigestPayload(
  envelope: Readonly<UnsignedCoreEnvelope>
): Readonly<UnsignedCoreEnvelope> {
  return {
    contract: envelope.contract,
    contractVersion: envelope.contractVersion,
    evaluationId: envelope.evaluationId,
    status: envelope.status,
    assertions: envelope.assertions,
    auditRef: envelope.auditRef,
    limitations: envelope.limitations,
    generatedAt: envelope.generatedAt
  };
}

export function computeCoreDigest(
  envelope: Readonly<UnsignedCoreEnvelope>
): CoreDigest {
  const payload = coreDigestPayload(envelope);

  return asCoreDigest(
    digest({
      schema: CORE_DIGEST_SCHEMA,
      payload
    })
  );
}

export function attachCoreDigest(
  envelope: Readonly<UnsignedCoreEnvelope>
): CoreOutputEnvelope {
  const payload = coreDigestPayload(envelope);

  return Object.freeze({
    ...payload,
    digest: computeCoreDigest(payload)
  });
}

export function verifyCoreDigest(
  envelope: Readonly<CoreOutputEnvelope>
): boolean {
  try {
    if (
      typeof envelope !== "object" ||
      envelope === null ||
      !isCoreDigest(envelope.digest)
    ) {
      return false;
    }

    const expected = computeCoreDigest(envelope);

    const suppliedBytes = Buffer.from(
      envelope.digest,
      "hex"
    );

    const expectedBytes = Buffer.from(
      expected,
      "hex"
    );

    if (
      suppliedBytes.length !== 32 ||
      expectedBytes.length !== 32
    ) {
      return false;
    }

    return timingSafeEqual(
      suppliedBytes,
      expectedBytes
    );
  } catch {
    return false;
  }
}
