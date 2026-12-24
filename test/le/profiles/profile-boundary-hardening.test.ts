import { describe,it,expect } from "vitest";
import fc from "fast-check";
import { Status } from "../../../src/validation/result";
import { LEFailureCode,type LEGuardId,type LEGuardResult } from "../../../src/profiles/le/le-profile.types";
import { LE_PROOF_OBLIGATIONS,dischargeLEGuard,dischargeLEProfile,proofValid,proofInvalid,proofIndeterminate,validateGuardProofConsistency,type LEProofPackage } from "../../../src/profiles/le/le-profile.proofs";
const ids=Object.keys(LE_PROOF_OBLIGATIONS) as LEGuardId[];
const pkg=()=>Object.fromEntries(ids.map(g=>[g,LE_PROOF_OBLIGATIONS[g].map(proofValid)])) as LEProofPackage;
const runtime=()=>ids.map(guard=>({guard,status:Status.VALID}) as LEGuardResult);
describe("fail-closed LE proof and runtime boundary",()=>{
 it("accepts all required guards and obligations exactly once",()=>expect(validateGuardProofConsistency(runtime(),dischargeLEProfile(pkg())).consistent).toBe(true));
 it("rejects empty, missing, duplicate and unknown runtime guards",()=>{
  const p=dischargeLEProfile(pkg()),r=runtime();
  for(const input of [[],r.slice(1),[...r,r[0]!],[...r.slice(1),{guard:"unknown",status:Status.VALID}]])
   expect(validateGuardProofConsistency(input as LEGuardResult[],p).consistent).toBe(false);
 });
 it("rejects missing, duplicate and unknown proof guards",()=>{
  const p=dischargeLEProfile(pkg());
  for(const rows of [p.guards.slice(1),[...p.guards,p.guards[0]!],[...p.guards.slice(1),{...p.guards[0]!,guard:"unknown"}]])
   expect(validateGuardProofConsistency(runtime(),{...p,guards:rows} as typeof p).consistent).toBe(false);
 });
 it("unknown obligation status never discharges, even at a typed cast",()=>fc.assert(fc.property(fc.string().filter(s=>!Object.values(Status).includes(s as Status)),fc.constantFrom(...ids),(status,g)=>{
  const rows=LE_PROOF_OBLIGATIONS[g].map(proofValid),bad=[{...rows[0]!,status},...rows.slice(1)];
  return !dischargeLEProfile({...pkg(),[g]:bad} as unknown as LEProofPackage).discharged;
 }),{seed:20261224,numRuns:200}));
 it("unknown extra package guard never discharges",()=>expect(dischargeLEProfile({...pkg(),extra:[]} as unknown as LEProofPackage).status).toBe(Status.INDETERMINATE));
 it("unknown failure code and inappropriate valid failure field cannot discharge",()=>{
  const g=ids[0]!,rows=LE_PROOF_OBLIGATIONS[g].map(proofValid);
  for(const change of [{status:Status.INVALID,failure:"FAKE"},{status:Status.VALID,failure:LEFailureCode.AUDIT_INVALID}])
   expect(dischargeLEGuard(g,[{...rows[0]!,...change},...rows.slice(1)] as never).discharged).toBe(false);
 });
 it("invalid known obligation dominates even when another obligation missing",()=>{
  const g="G_evidence",first=LE_PROOF_OBLIGATIONS[g][0]!;
  expect(dischargeLEGuard(g,[proofInvalid(first,LEFailureCode.EVIDENCE_INVALID)]).status).toBe(Status.INVALID);
 });
 it("forged profile aggregate and guard result cannot pass",()=>{
  const p=dischargeLEProfile(pkg());
  expect(validateGuardProofConsistency(runtime(),{...p,discharged:false}).consistent).toBe(false);
  expect(validateGuardProofConsistency(runtime(),{...p,status:Status.INDETERMINATE}).consistent).toBe(false);
  expect(validateGuardProofConsistency(runtime(),{...p,guards:[{...p.guards[0]!,failed:[proofInvalid(LE_PROOF_OBLIGATIONS.G_purpose[0],LEFailureCode.PURPOSE_INVALID)]},...p.guards.slice(1)]}).consistent).toBe(false);
 });
 it("matching known INVALID and INDETERMINATE are consistent but not discharged",()=>{
  const g="G_purpose",first=LE_PROOF_OBLIGATIONS[g][0],f=LEFailureCode.PURPOSE_INVALID;
  for(const status of [Status.INVALID,Status.INDETERMINATE] as const){
   const p=dischargeLEProfile({...pkg(),[g]:LE_PROOF_OBLIGATIONS[g].map(o=>o===first?(status===Status.INVALID?proofInvalid(o,f):proofIndeterminate(o,f)):proofValid(o))});
   const r=runtime().map<LEGuardResult>(x=>x.guard===g?{guard:g,status,failure:f}:x);
   expect(p.discharged).toBe(false);expect(validateGuardProofConsistency(r,p).consistent).toBe(true);
   expect(validateGuardProofConsistency(r.map<LEGuardResult>(x=>x.guard===g?{guard:g,status,failure:LEFailureCode.AUDIT_INVALID}:x),p).consistent).toBe(false);
  }
 });
 it("malformed record/accessor and sparse array fail safely without invoking getters",()=>{
  const g="G_evidence",rows=LE_PROOF_OBLIGATIONS[g].map(proofValid);
  let called=false;const x={...rows[0]!};Object.defineProperty(x,"status",{enumerable:true,get(){called=true;throw Error("getter");}});
  expect(dischargeLEGuard(g,[x,...rows.slice(1)]).discharged).toBe(false);expect(called).toBe(false);
  expect(dischargeLEGuard(g,Array(rows.length)).discharged).toBe(false);
  expect(dischargeLEProfile(null as never).discharged).toBe(false);
  expect(validateGuardProofConsistency(runtime(),null as never).consistent).toBe(false);
 });
 it("obligation definitions and proof results are immutable",()=>{
  expect(Object.isFrozen(LE_PROOF_OBLIGATIONS)).toBe(true);expect(Object.isFrozen(LE_PROOF_OBLIGATIONS.G_evidence)).toBe(true);
  const p=dischargeLEProfile(pkg());expect(Object.isFrozen(p.guards[0]!.obligations[0])).toBe(true);expect(Reflect.set(p.guards[0]!,"status",Status.INVALID)).toBe(false);
 });
});
