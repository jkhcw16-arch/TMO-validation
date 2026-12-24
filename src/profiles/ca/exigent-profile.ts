import {reviewProfile,type DomainProfileContext,type EvidenceBinding,type ProfileReview} from "./core-contract.js";
import {validateExigentFixture,type ExigentFixtureResult} from "./legacy/src/validator.mjs";
import {CA_PROFILE_VERSION} from "./ca-profile.js";

export interface ExigentReviewInput {
  readonly fixture:unknown;
  readonly bindings:readonly EvidenceBinding[];
}
interface FixtureSource {readonly id:string;readonly origin?:string}
interface FixtureShape {
  readonly resources:{readonly sourceRecords:readonly FixtureSource[]};
  readonly claimedIndependentEvidenceCount?:number;
  readonly proposedFindingStrength?:number;
  readonly provenanceBound?:number;
}
export type ExigentReview=ProfileReview<"CA",typeof CA_PROFILE_VERSION,ExigentFixtureResult>;
/** The recovered synthetic evaluator never establishes the legal merits. */
export function validateExigentReview(context:DomainProfileContext<ExigentReviewInput>):ExigentReview {
  return reviewProfile("CA",CA_PROFILE_VERSION,context,domain=>{
    const f=domain.fixture as FixtureShape;
    return f.resources.sourceRecords.map(s=>s.id);
  },domain=>{
    const f=domain.fixture as FixtureShape;
    const detail=validateExigentFixture(f);
    const sources=f.resources.sourceRecords;
    const origins=new Set(sources.map(s=>s.origin).filter(s=>typeof s==="string"&&s.trim()));
    const extra:string[]=[];
    if(new Set(sources.map(s=>s.id)).size!==sources.length) extra.push("DUPLICATE_SOURCE_ID");
    if(f.claimedIndependentEvidenceCount!==undefined &&
       (!Number.isInteger(f.claimedIndependentEvidenceCount)||f.claimedIndependentEvidenceCount<0||
       f.claimedIndependentEvidenceCount>origins.size)) extra.push("LE-104_ORIGIN_INDEPENDENCE");
    if(f.proposedFindingStrength!==undefined &&
       (typeof f.provenanceBound!=="number"||f.provenanceBound<0||f.provenanceBound>1||
       f.proposedFindingStrength<0||f.proposedFindingStrength>1||
       f.proposedFindingStrength>f.provenanceBound)) extra.push("LE-105_PROVENANCE_BOUND");
    return {status:detail.status==="INVALID"||extra.length?"INVALID":"INDETERMINATE",
      failures:[...detail.failures,...extra],detail,
      limitations:["Synthetic fixture predicates remain unresolved; no legal authorization or constitutional outcome is inferred.",
        "Origin labels and provenance bounds are submitted representations, not authenticated source independence."]};
  });
}
