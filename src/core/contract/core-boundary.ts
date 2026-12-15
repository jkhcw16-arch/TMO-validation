import {
  CORE_OUTPUT_CONTRACT,
  CORE_OUTPUT_VERSION,
  CoreOutputStatus,
  type CoreOutputEnvelope
} from "./core-output.types";

export type CoreBoundaryFailure =
  | "WRONG_CONTRACT"
  | "UNSUPPORTED_VERSION"
  | "MALFORMED_TIMESTAMP"
  | "EMPTY_DIGEST"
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

function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" &&
    value.trim().length > 0;
}

export function validateCoreBoundary(
  e: Readonly<CoreOutputEnvelope>
): CoreBoundaryResult {
  const failures: CoreBoundaryFailure[] = [];

  if (
    typeof e !== "object" ||
    e === null ||
    Array.isArray(e)
  ) {
    return {
      status: "INVALID",
      failures: ["MALFORMED_ENVELOPE"]
    };
  }

  if (e.contract !== CORE_OUTPUT_CONTRACT) {
    failures.push("WRONG_CONTRACT");
  }

  if (e.contractVersion !== CORE_OUTPUT_VERSION) {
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
  }

  if (!nonEmptyString(e.auditRef)) {
    failures.push("EMPTY_AUDIT_REF");
  }

  if (
    !nonEmptyString(e.evaluationId) ||
    !Array.isArray(e.limitations) ||
    e.limitations.some(
      limitation => typeof limitation !== "string"
    )
  ) {
    failures.push("MALFORMED_ENVELOPE");
  }

  if (
    !Array.isArray(e.assertions) ||
    e.assertions.some(
      a =>
        typeof a !== "object" ||
        a === null ||
        !nonEmptyString(a.id) ||
        !nonEmptyString(a.statement)
    )
  ) {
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

  if (failures.length > 0) {
    return {
      status: "INVALID",
      failures: Object.freeze(failures)
    };
  }

  if (e.status === CoreOutputStatus.INDETERMINATE) {
    return {
      status: "INDETERMINATE",
      failures: ["INDETERMINATE_CORE"]
    };
  }

  return {
    status: "VALID",
    envelope: e
  };
}
