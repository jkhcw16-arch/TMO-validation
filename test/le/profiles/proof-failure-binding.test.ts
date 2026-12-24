import { describe,it,expect } from "vitest";
import { Status } from "../../../src/validation/result";
import { LEFailureCode } from "../../../src/profiles/le/le-profile.types";
import { dischargeLEGuard,proofInvalid,proofValid,LE_PROOF_OBLIGATIONS } from "../../../src/profiles/le/le-profile.proofs";
describe("LE failure binding",()=>{
 it("rejects audit failure injected into purpose proof",()=>{
  const rows=LE_PROOF_OBLIGATIONS.G_purpose.map(proofValid);
  expect(dischargeLEGuard("G_purpose",[proofInvalid("purposeExists",LEFailureCode.AUDIT_INVALID),...rows.slice(1)]).status).toBe(Status.INDETERMINATE);
 });
 it("preserves legitimate purpose failure",()=>{
  expect(dischargeLEGuard("G_purpose",[proofInvalid("purposeExists",LEFailureCode.PURPOSE_MISSING)]).status).toBe(Status.INVALID);
 });
});
