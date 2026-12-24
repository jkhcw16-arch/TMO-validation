import {
  CORE_OUTPUT_CONTRACT,
  CORE_OUTPUT_VERSION,
  CoreOutputStatus,
  type CoreOutputEnvelope
} from "./core-output.types.js";

import {
  validateCoreAssertions
} from "./core-assertion.js";

import {
  isCoreDigest,
  verifyCoreDigest
} from "./core-digest.js";

export type CoreBoundaryFailure =
  | "WRONG_CONTRACT"
  | "UNSUPPORTED_VERSION"
  | "MALFORMED_TIMESTAMP"
  | "EMPTY_DIGEST"
  | "MALFORMED_DIGEST"
  | "DIGEST_MISMATCH"
  | "EMPTY_AUDIT_REF"
  | "MALFORMED_ASSERTION"
  | "MALFORMED_ENVELOPE"
  | "UNKNOWN_CORE_STATUS"
  | "INVALID_CORE"
  | "INDETERMINATE_CORE";

export type CoreBoundaryResult =
  | {
      readonly status: "VALID";
      readonly envelope: Readonly<CoreOutputEnvelope>;
    }
  | {
      readonly status: "INVALID";
      readonly failures: readonly CoreBoundaryFailure[];
    }
  | {
      readonly status: "INDETERMINATE";
      readonly failures: readonly CoreBoundaryFailure[];
    };

const ENVELOPE_KEYS = new Set([
  "contract",
  "contractVersion",
  "evaluationId",
  "status",
  "assertions",
  "auditRef",
  "limitations",
  "generatedAt",
  "digest"
]);

function nonEmptyString(
  value: unknown
): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0
  );
}

function validEnvelopeStructure(
  value: unknown
): boolean {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value)
  ) {
    return false;
  }

  const prototype = Object.getPrototypeOf(value);

  if (
    prototype !== Object.prototype &&
    prototype !== null
  ) {
    return false;
  }

  const keys = Reflect.ownKeys(value);

  if (keys.length !== ENVELOPE_KEYS.size) {
    return false;
  }

  for (const key of keys) {
    if (
      typeof key !== "string" ||
      !ENVELOPE_KEYS.has(key)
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

  return true;
}

function validLimitations(
  value: unknown
): boolean {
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
      !("value" in descriptor) ||
      typeof descriptor.value !== "string"
    ) {
      return false;
    }
  }

  return true;
}

export function validateCoreBoundary(
  e: Readonly<CoreOutputEnvelope>
): CoreBoundaryResult {
  const failures: CoreBoundaryFailure[] = [];

  try {
    if (!validEnvelopeStructure(e)) {
      return {
        status: "INVALID",
        failures: ["MALFORMED_ENVELOPE"]
      };
    }

    if (e.contract !== CORE_OUTPUT_CONTRACT) {
      failures.push("WRONG_CONTRACT");
    }

    if (
      e.contractVersion !== CORE_OUTPUT_VERSION
    ) {
      failures.push("UNSUPPORTED_VERSION");
    }

    if (
      typeof e.generatedAt !== "string" ||
      !Number.isFinite(Date.parse(e.generatedAt))
    ) {
      failures.push("MALFORMED_TIMESTAMP");
    }

    if (!nonEmptyString(e.digest)) {
      failures.push("EMPTY_DIGEST");
    } else if (!isCoreDigest(e.digest)) {
      failures.push("MALFORMED_DIGEST");
    }

    if (!nonEmptyString(e.auditRef)) {
      failures.push("EMPTY_AUDIT_REF");
    }

    if (
      !nonEmptyString(e.evaluationId) ||
      !validLimitations(e.limitations)
    ) {
      failures.push("MALFORMED_ENVELOPE");
    }

    if (!validateCoreAssertions(e.assertions)) {
      failures.push("MALFORMED_ASSERTION");
    }

    if (
      e.status !== CoreOutputStatus.VALID &&
      e.status !== CoreOutputStatus.INVALID &&
      e.status !== CoreOutputStatus.INDETERMINATE
    ) {
      failures.push("UNKNOWN_CORE_STATUS");
    }

    if (e.status === CoreOutputStatus.INVALID) {
      failures.push("INVALID_CORE");
    }

    if (
      failures.length === 0 &&
      !verifyCoreDigest(e)
    ) {
      failures.push("DIGEST_MISMATCH");
    }

    if (failures.length > 0) {
      return {
        status: "INVALID",
        failures: Object.freeze(failures)
      };
    }

    if (
      e.status === CoreOutputStatus.INDETERMINATE
    ) {
      return {
        status: "INDETERMINATE",
        failures: ["INDETERMINATE_CORE"]
      };
    }

    return {
      status: "VALID",
      envelope: e
    };
  } catch {
    return {
      status: "INVALID",
      failures: ["MALFORMED_ENVELOPE"]
    };
  }
}
