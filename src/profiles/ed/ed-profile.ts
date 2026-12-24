import { reviewProfile, type DomainProfile, type DomainProfileContext, type EvidenceBinding,
  type ProfileReview, type ProfileCompatibility } from "./core-contract.js";
import { validateEDMatter, type EDMatterGraph, type EDMatterValidationResult } from "./ed-matter-validation.js";
export const ED_PROFILE_VERSION="0.1.0-rc.2" as const;
export interface EDProfileInput {
  readonly matter:EDMatterGraph;
  readonly bindings:readonly EvidenceBinding[];
}
export type EDProfileReview=ProfileReview<"ED",typeof ED_PROFILE_VERSION,EDMatterValidationResult>;
export const ED_COMPATIBILITY:ProfileCompatibility<"ED",typeof ED_PROFILE_VERSION>={
  profileId:"ED",profileVersion:ED_PROFILE_VERSION,supportedCoreContracts:["TMO_CORE_OUTPUT@1.0.0"]
};
function refs(input:Readonly<EDProfileInput>):readonly string[] {
  const m=input.matter;
  return [...m.dataSourceIds,...m.collectedItemIds,...m.representationIds,...m.activeHoldResourceIds,
    ...m.stages.flatMap(s=>[...s.resourceIds,...s.inputResourceIds,...s.outputResourceIds]),
    ...m.edToLeInputs.flatMap(i=>[i.id,...i.parentIds,...i.sourceRecordIds,...i.exceptionIds,
      ...(i.sourceRef?[i.sourceRef]:[]),...(i.representationRef?[i.representationRef]:[]),...(i.originId?[i.originId]:[])])];
}
export const edProfile:DomainProfile<"ED",typeof ED_PROFILE_VERSION,EDProfileInput,EDProfileReview>={
  id:"ED",version:ED_PROFILE_VERSION,
  validate(context:DomainProfileContext<EDProfileInput>):EDProfileReview {
    return reviewProfile("ED",ED_PROFILE_VERSION,context,refs,domain=>{
      const detail=validateEDMatter(domain.matter);
      const unresolved=detail.status!=="VALID" || domain.matter.edToLeInputs.length===0;
      return {status:detail.status==="INVALID"?"INVALID":unresolved?"INDETERMINATE":"VALID",
        failures:detail.failedInvariants,detail,limitations:[...detail.reasons,...detail.limitations,
          "ED lifecycle assessment does not establish authenticity, truth, admissibility, or merits."]};
    });
  }
};
