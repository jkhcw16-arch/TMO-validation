/** New profile bridge, not part of the upstream core snapshot. */
import {
  CORE_OUTPUT_VERSION, validateCoreBoundary, type CoreOutputEnvelope,
  type CoreBoundaryFailure
} from "../../core/contract/index.js";
import { canonicalize, digest } from "../../validation/canonical.js";
import { createProfessionalReviewPacket, type ProfessionalReviewPacket } from "../domain-profile.js";
import type { DomainProfileContext, DomainStatus, DomainGuardResult } from "../domain-profile.types.js";

export interface EvidenceBinding {
  readonly domainRef: string;
  readonly assertionId: string;
  readonly evidenceRef: string;
}
export interface DomainAssessment<R> {
  readonly status: DomainStatus;
  readonly failures: readonly string[];
  readonly limitations: readonly string[];
  readonly detail: R;
}
export type ReviewGuard = "CORE" | "BINDINGS" | "DOMAIN" | "UNCERTAINTY";
export interface ProfileReviewRecord<I extends string,V extends string,R> {
  readonly profile: I;
  readonly version: V;
  readonly status: DomainStatus;
  readonly disposition: "REVIEW_READY" | "HOLD_FOR_REVIEW" | "REJECTED";
  readonly contractVersion: typeof CORE_OUTPUT_VERSION;
  readonly coreDigest: string;
  readonly coreEnvelope: Readonly<CoreOutputEnvelope>;
  readonly domainDigest: string;
  readonly bindings: readonly EvidenceBinding[];
  readonly guards: readonly DomainGuardResult<ReviewGuard,string>[];
  readonly failures: readonly string[];
  readonly assessment: R | null;
  readonly limitations: readonly string[];
  readonly scope: "STRUCTURAL_REVIEW_ONLY";
}
export type ProfileReview<I extends string,V extends string,R> =
  | { readonly status:"INVALID"; readonly boundaryFailures:readonly CoreBoundaryFailure[]; readonly packet:null }
  | { readonly status:DomainStatus; readonly boundaryFailures:readonly CoreBoundaryFailure[];
      readonly packet:ProfessionalReviewPacket<ProfileReviewRecord<I,V,R>>;
      readonly receiptDigest:string };

const snap = <T>(x:T):T => JSON.parse(canonicalize(x)) as T;
function deepFreeze<T>(x:T):T {
  if (x && typeof x === "object") {
    for (const v of Object.values(x)) deepFreeze(v);
    Object.freeze(x);
  }
  return x;
}
const nonblank=(x:unknown):x is string => typeof x==="string" && x.trim().length>0;
const guard=(g:ReviewGuard,status:DomainStatus,failure:string):DomainGuardResult<ReviewGuard,string> =>
  status==="VALID"?{guard:g,status}:{guard:g,status,failure};

/**
 * Digest-bound review only. Digest verification does not authenticate the
 * asserted source/actor or verify the signed runtime audit history.
 * All inputs must be canonical JSON data, not executable objects.
 */
export function reviewProfile<I extends string,V extends string,C extends {readonly bindings:readonly EvidenceBinding[]},R>(
  profile:I, version:V, context:DomainProfileContext<C>,
  requiredRefs:(domain:Readonly<C>)=>readonly string[],
  assess:(domain:Readonly<C>,addressable:ReadonlySet<string>)=>DomainAssessment<R>,
):ProfileReview<I,V,R> {
  const boundary=validateCoreBoundary(context.core);
  if(boundary.status==="INVALID") return deepFreeze({status:"INVALID",boundaryFailures:boundary.failures,packet:null});
  // Even an indeterminate boundary has verified its digest and structure.
  const core=deepFreeze(snap(context.core)) as Readonly<CoreOutputEnvelope>;
  let domainDigest="", bindings:EvidenceBinding[]=[], result:DomainAssessment<R>|null=null;
  let bindingStatus:DomainStatus="VALID", domainStatus:DomainStatus="VALID", uncertain=false;
  const failures:string[]=[], limitations:string[]=[
    ...core.limitations,
    "Review packet is not an authorization, judicial determination, evidentiary admission, or signed audit proof."
  ];
  try {
    const domain=deepFreeze(snap(context.domain));
    domainDigest=digest(domain);
    if (!Array.isArray(domain.bindings)) throw new TypeError("bindings must be an array");
    const needed=new Set(requiredRefs(domain));
    if ([...needed].some(ref=>!nonblank(ref))) throw new TypeError("Blank required reference");
    const matched=new Set<string>(), keys=new Set<string>();
    for (const b of domain.bindings) {
      if (!b || typeof b!=="object" || Object.keys(b).length!==3 ||
          !nonblank(b.domainRef) || !nonblank(b.assertionId) || !nonblank(b.evidenceRef)) {
        failures.push("MALFORMED_BINDING"); bindingStatus="INVALID"; continue;
      }
      const key=canonicalize([b.domainRef,b.assertionId,b.evidenceRef]);
      if(keys.has(key)) { failures.push("DUPLICATE_BINDING"); bindingStatus="INVALID"; continue; }
      keys.add(key);
      bindings.push(b);
      const a=core.assertions.find(x=>x.id===b.assertionId);
      if(!needed.has(b.domainRef)||b.domainRef!==b.evidenceRef||!a||!a.evidence.some(e=>e===b.evidenceRef)) {
        failures.push("UNRESOLVED_BINDING"); bindingStatus="INVALID"; continue;
      }
      matched.add(b.domainRef);
      if(a.confidence.status!=="ESTABLISHED"||a.kind==="UNCERTAINTY") uncertain=true;
    }
    for (const ref of needed) if(!matched.has(ref)) {
      if(bindingStatus!=="INVALID") bindingStatus="INDETERMINATE";
      failures.push("MISSING_EVIDENCE_BINDING");
      limitations.push(`No core evidence binding for ${ref}.`);
    }
    // The recovered validator receives declared references for structural checking;
    // the separate binding guard establishes whether each is actually addressable.
    result=assess(domain,needed);
    domainStatus=result.status;
    failures.push(...result.failures);
    limitations.push(...result.limitations);
  } catch {
    domainStatus="INVALID";
    failures.push("MALFORMED_DOMAIN");
    limitations.push("Domain input failed canonical JSON or structural validation.");
  }
  if (core.assertions.some(a=>a.confidence.status!=="ESTABLISHED" || a.kind==="UNCERTAINTY") ||
      core.limitations.length>0 || core.assertions.length===0) uncertain=true;
  const guards=[
    guard("CORE",boundary.status,"INDETERMINATE_CORE"),
    guard("BINDINGS",bindingStatus,"EVIDENCE_BINDINGS_NOT_ESTABLISHED"),
    guard("DOMAIN",domainStatus,"DOMAIN_NOT_CONFORMANT_OR_UNRESOLVED"),
    guard("UNCERTAINTY",uncertain?"INDETERMINATE":"VALID","CORE_UNCERTAINTY_PRESERVED")
  ];
  const status:DomainStatus=guards.some(g=>g.status==="INVALID")?"INVALID":
    guards.some(g=>g.status==="INDETERMINATE")?"INDETERMINATE":"VALID";
  const record:ProfileReviewRecord<I,V,R>={
    profile,version,status,disposition:status==="VALID"?"REVIEW_READY":status==="INVALID"?"REJECTED":"HOLD_FOR_REVIEW",
    contractVersion:CORE_OUTPUT_VERSION,coreDigest:core.digest,coreEnvelope:core,domainDigest,bindings,
    guards,failures:[...new Set([...failures,...guards.flatMap(g=>g.status==="VALID"?[]:[g.failure])])],
    assessment:result?.detail??null,limitations,scope:"STRUCTURAL_REVIEW_ONLY"
  };
  const packet=deepFreeze(snap(createProfessionalReviewPacket({core,domain:context.domain},record)));
  return deepFreeze({status,boundaryFailures:boundary.status==="VALID"?[]:boundary.failures,packet,receiptDigest:digest(packet)});
}

/** Verify structural replay inputs and checksum integrity, not signature/identity. */
export function verifyReviewReceipt<I extends string,V extends string,R>(
  review:ProfileReview<I,V,R>, domain:unknown
):boolean {
  try {
    if(review.packet===null) return false;
    const r=review.packet.profileResult;
    return validateCoreBoundary(r.coreEnvelope).status!=="INVALID" &&
      r.coreDigest===r.coreEnvelope.digest &&
      r.domainDigest===digest(domain) &&
      review.status===r.status &&
      review.packet.coreEvaluationId===r.coreEnvelope.evaluationId &&
      review.packet.coreAuditRef===r.coreEnvelope.auditRef &&
      canonicalize(review.packet.assertions)===canonicalize(r.coreEnvelope.assertions) &&
      digest(review.packet)===review.receiptDigest;
  } catch {return false;}
}
