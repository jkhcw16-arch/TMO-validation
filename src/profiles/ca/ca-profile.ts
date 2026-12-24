import { canonicalize, reviewProfile, type DomainProfile, type DomainProfileContext, type EvidenceBinding,
  type ProfileReview, type ProfileCompatibility, type CoreOutputEnvelope } from "./core-contract.js";
import { CA_CANONICAL_RESOURCE_TYPES, type CAResource } from "./ca-types.js";
import { validateCAAnalysis, type CAValidationResult } from "./ca-validation.js";
import { validateCADoctrine,validateCADoctrineComponent,type CADoctrineComponent } from "./ca-doctrine.js";
import { validateCAApplication } from "./ca-application.js";
import { validateCAPrecedent } from "./ca-precedent.js";
import { validateCAConclusion,type CAApplicationConclusionReadiness } from "./ca-conclusion.js";

export const CA_PROFILE_VERSION="0.1.0-rc.3" as const;
/** The caller requests a specific LE record; it never supplies trusted keys or an anchor. */
export interface CALEReference {readonly matterId:string;readonly cutoff:string;readonly chainId:string;readonly recordDigest:string}
export interface CAProfileInput {
  readonly resources:readonly CAResource[];
  readonly bindings:readonly EvidenceBinding[];
  readonly doctrineComponents?:readonly CADoctrineComponent[];
  readonly qualifiedLE?:CALEReference;
}
export type LEPredicateKind="PROPOSITION"|"FACT_QUALIFICATION"|"EPISTEMIC_ASSESSMENT";
export interface LEQualifiedPredicate {
  readonly id:string;readonly kind:LEPredicateKind;readonly propositionId:string;readonly status:"VALID"|"INVALID"|"INDETERMINATE";
}
export interface LEQualifiedSnapshot {
  readonly schema:"TMO_LE_CA_HANDOFF_V1";
  readonly matterId:string;readonly cutoff:string;readonly coreEvaluationId:string;readonly coreAuditRef:string;readonly coreDigest:string;
  readonly predicates:readonly LEQualifiedPredicate[];
}
/** This resolver is trusted application configuration, not a field accepted from a CA request.
 * It MUST independently authenticate the entire LE lineage, nested snapshot and retained current
 * head using the authoritative TMO audit runtime and external trust. It returns the exact
 * authenticated entry's record digest and value, or null. A caller's self-asserted flag cannot
 * satisfy this contract. No production resolver is configured by default.
 */
export interface AuthenticatedLERecord {
  readonly chainId:string;readonly trustedHead:string;readonly recordDigest:string;readonly snapshot:unknown;
}
export type ResolveAuthenticatedLE=(ref:Readonly<CALEReference>)=>AuthenticatedLERecord|null;
export interface CAProfileAssessment extends CAValidationResult {
  readonly deepIssues:readonly {readonly code:string;readonly detail:string}[];
  readonly holds:readonly string[];
  readonly authenticatedLE:{readonly chainId:string;readonly trustedHead:string;readonly recordDigest:string}|null;
}
export type CAProfileReview=ProfileReview<"CA",typeof CA_PROFILE_VERSION,CAProfileAssessment>;
export const CA_COMPATIBILITY:ProfileCompatibility<"CA",typeof CA_PROFILE_VERSION>={
  profileId:"CA",profileVersion:CA_PROFILE_VERSION,supportedCoreContracts:["TMO_CORE_OUTPUT@1.0.0"]
};
const HEX=/^[a-f0-9]{64}$/;
const nonblank=(v:unknown):v is string=>typeof v==="string"&&v.trim().length>0;
const instant=(v:unknown):v is string=>typeof v==="string"&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;
const exact=(x:unknown,keys:readonly string[]):x is Record<string,unknown>=>Boolean(x&&typeof x==="object"&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k)));
const duplicate=(a:readonly string[])=>new Set(a).size!==a.length;
function refs(input:Readonly<CAProfileInput>):readonly string[] {
  if(!Array.isArray(input.resources)||input.resources.some(r=>!r||!CA_CANONICAL_RESOURCE_TYPES.includes(r.type))) throw new TypeError("Unknown CA resource");
  return (input.resources as readonly CAResource[]).flatMap(r=>{
    switch(r.type){
      case "CAConstitutionalProvision":return [r.sourceRef];
      case "CAAuthority":return [r.sourceRef,...r.leEvidenceIds];
      case "CAPrecedent":return [...r.sourceRefs,...r.relevantFactIds];
      case "CAApplication":return [...r.propositionIds,...r.factQualificationIds,...r.epistemicAssessmentIds];
      case "CAJusticiabilityFinding":return r.dimensions.flatMap(d=>d.evidenceIds);
      case "CACounterargument":return r.evidenceIds;
      default:return [];
    }
  });
}
function verifyHandoff(core:Readonly<CoreOutputEnvelope>,d:Readonly<CAProfileInput>,resolver?:ResolveAuthenticatedLE){
  const holds:string[]=[], errors:string[]=[], ref=d.qualifiedLE,apps=d.resources.filter(r=>r.type==="CAApplication");
  let authenticatedLE:CAProfileAssessment["authenticatedLE"]=null;
  if(!apps.length)return {holds,errors,authenticatedLE};
  if(!ref){holds.push("LE_AUTHENTICATED_QUALIFICATION_REQUIRED");return {holds,errors,authenticatedLE};}
  if(!exact(ref,["matterId","cutoff","chainId","recordDigest"])||!nonblank(ref.matterId)||!nonblank(ref.chainId)||!instant(ref.cutoff)||
     !instant(core.generatedAt)||Date.parse(core.generatedAt)>Date.parse(ref.cutoff)||typeof ref.recordDigest!=="string"||!HEX.test(ref.recordDigest)){
    errors.push("LE_HANDOFF_REFERENCE_MALFORMED");return {holds,errors,authenticatedLE};
  }
  if(!resolver){holds.push("LE_TRUST_RESOLVER_UNCONFIGURED");return {holds,errors,authenticatedLE};}
  let r:AuthenticatedLERecord|null;
  try{r=resolver(Object.freeze({...ref}));}catch{r=null;}
  if(!r){holds.push("LE_AUTHENTICATED_RECORD_UNAVAILABLE");return {holds,errors,authenticatedLE};}
  if(r.chainId!==ref.chainId||r.recordDigest!==ref.recordDigest||r.trustedHead!==ref.recordDigest||
     !exact(r.snapshot,["schema","matterId","cutoff","coreEvaluationId","coreAuditRef","coreDigest","predicates"])){
    errors.push("LE_AUTHENTICATED_RECORD_MISMATCH");return {holds,errors,authenticatedLE};
  }
  const s=r.snapshot;
  if(s.schema!=="TMO_LE_CA_HANDOFF_V1"||s.matterId!==ref.matterId||s.cutoff!==ref.cutoff||
     s.coreEvaluationId!==core.evaluationId||s.coreAuditRef!==core.auditRef||s.coreDigest!==core.digest||
     !Array.isArray(s.predicates)||s.predicates.length>1000){
    errors.push("LE_SCOPE_OR_CORE_BINDING_MISMATCH");return {holds,errors,authenticatedLE};
  }
  const rows=new Map<string,LEQualifiedPredicate>();
  for(const x of s.predicates){
    if(!exact(x,["id","kind","propositionId","status"])||!nonblank(x.id)||!nonblank(x.propositionId)||
       typeof x.kind!=="string"||!["PROPOSITION","FACT_QUALIFICATION","EPISTEMIC_ASSESSMENT"].includes(x.kind)||
       typeof x.status!=="string"||!["VALID","INVALID","INDETERMINATE"].includes(x.status)||rows.has(x.id)){
      errors.push("LE_PREDICATE_MALFORMED_OR_DUPLICATE");continue;
    }
    const p=x as unknown as LEQualifiedPredicate;rows.set(p.id,p);
  }
  // Identity and predicate kind are not interchangeable. Each qualification must attach to
  // an exact application proposition, and all declared qualifications must be assessed.
  for(const app of apps){
    const props=new Set(app.propositionIds);
    const fact=new Set<string>(), ep=new Set<string>();
    for(const [kind,ids] of [["PROPOSITION",app.propositionIds],["FACT_QUALIFICATION",app.factQualificationIds],["EPISTEMIC_ASSESSMENT",app.epistemicAssessmentIds]] as const){
      if(duplicate(ids))errors.push("CA_DUPLICATE_LE_PREDICATE");
      for(const id of ids){
        const p=rows.get(id);
        if(!p){holds.push("LE_PREDICATE_NOT_AUTHENTICATED");continue;}
        if(p.kind!==kind||!props.has(p.propositionId)||(kind==="PROPOSITION"&&p.propositionId!==p.id)){
          errors.push("LE_PREDICATE_KIND_OR_PROPOSITION_MISMATCH");continue;
        }
        if(p.status==="INVALID"){errors.push("LE_PREDICATE_INVALID");continue;}
        if(p.status==="INDETERMINATE"){holds.push("LE_PREDICATE_INDETERMINATE");continue;}
        if(kind==="FACT_QUALIFICATION")fact.add(p.propositionId);
        if(kind==="EPISTEMIC_ASSESSMENT")ep.add(p.propositionId);
      }
    }
    if([...props].some(id=>!fact.has(id)||!ep.has(id)))holds.push("LE_QUALIFICATION_COVERAGE_INCOMPLETE");
  }
  authenticatedLE={chainId:r.chainId,trustedHead:r.trustedHead,recordDigest:r.recordDigest};
  return {holds,errors,authenticatedLE};
}
function assess(core:Readonly<CoreOutputEnvelope>,domain:Readonly<CAProfileInput>,declaredRefs:ReadonlySet<string>,resolver?:ResolveAuthenticatedLE){
  const base=validateCAAnalysis(domain.resources,declaredRefs);
  const holds:string[]=[],deepIssues:{code:string;detail:string}[]=[];
  const ofType=<T extends CAResource["type"]>(type:T)=>new Map(domain.resources.filter((x):x is Extract<CAResource,{type:T}>=>x.type===type).map(x=>[x.id,x]));
  const authorities=ofType("CAAuthority"),precedents=ofType("CAPrecedent"),claims=ofType("CAClaim"),provisions=ofType("CAConstitutionalProvision"),
    issues=ofType("CAIssue"),doctrines=ofType("CADoctrine"),standards=ofType("CAStandardOfReview"),applications=ofType("CAApplication"),
    counterarguments=ofType("CACounterargument");
  const components=new Map<string,CADoctrineComponent>();
  const deep=(r:{valid:boolean;issues:readonly {code:string;detail:string}[]})=>{if(!r.valid)deepIssues.push(...r.issues.map(x=>({code:x.code,detail:x.detail})));};
  if(domain.doctrineComponents!==undefined){
    if(!Array.isArray(domain.doctrineComponents))throw new TypeError("Doctrine component registry must be an array");
    for(const c of domain.doctrineComponents){
      if(!c||!nonblank(c.id)||components.has(c.id)||domain.resources.some(r=>r.id===c.id)||
        !["ELEMENT","EXCEPTION"].includes(c.kind)||!doctrines.has(c.doctrineId)){
        deepIssues.push({code:"CA_DOCTRINE_COMPONENT_MALFORMED",detail:"Unrecognized, duplicated or orphan doctrine component."});continue;
      }
      components.set(c.id,c);
    }
  }else if(doctrines.size)holds.push("CA_DOCTRINE_COMPONENTS_UNRESOLVED");
  const dctx={provisions,authorities,precedents,components};
  for(const c of components.values()){
    const d=doctrines.get(c.doctrineId)!;
    if(!(c.kind==="ELEMENT"?d.elementIds:d.exceptionIds).includes(c.id))deepIssues.push({code:"CA_DOCTRINE_COMPONENT_UNREFERENCED",detail:c.id});
    deep(validateCADoctrineComponent(c,dctx));
  }
  for(const doctrine of doctrines.values()){
    const check=validateCADoctrine(doctrine,dctx);
    // Absent optional registry means missing evidence; explicitly supplied broken registry is invalid.
    const report=domain.doctrineComponents===undefined?check.issues.filter(x=>x.code!=="CA_DOCTRINE_COMPONENT_MISSING"):check.issues;
    deep({valid:report.length===0,issues:report});
  }
  for(const p of precedents.values())deep(validateCAPrecedent(p,{authorities,claims}));
  const readiness=new Map<string,CAApplicationConclusionReadiness>();
  for(const app of applications.values()){
    const check=validateCAApplication(app,{issues,doctrines,standards,authorities,precedents,counterarguments,leResourceIds:declaredRefs});
    deep(check);readiness.set(app.id,check.valid?"READY":"INVALID");
    if(app.supportingArgumentIds.length)holds.push("CA_SUPPORTING_ARGUMENTS_UNRESOLVED");
    const appAuthorities=app.authorityIds.map(id=>authorities.get(id)??authorities.get(precedents.get(id)?.authorityId??""));
    if(appAuthorities.some(a=>a&&["LIMITED","DISTINGUISHED","INDETERMINATE"].includes(a.currentStatus)))holds.push("CA_CURRENT_AUTHORITY_SCOPE_UNRESOLVED");
  }
  if([...authorities.values()].some(a=>a.currentStatus==="INDETERMINATE"||a.bindingStatus==="INDETERMINATE"))holds.push("CA_AUTHORITY_STATUS_UNRESOLVED");
  if(standards.size||domain.resources.some(r=>r.type==="CARemedy"||r.type==="CAJusticiabilityFinding"))holds.push("CA_PROFESSIONAL_REVIEW_REQUIRED");
  for(const c of ofType("CAConclusion").values()){
    deep(validateCAConclusion(c,{issues,applications,applicationReadiness:readiness,authorities,precedents,counterarguments}));
    holds.push("CA_MERITS_DETERMINATION_NOT_AUTHORIZED");
  }
  if(!domain.resources.length||!issues.size||!applications.size)holds.push("CA_REQUIRED_ANALYSIS_GRAPH_MISSING");
  const le=verifyHandoff(core,domain,resolver);
  holds.push(...le.holds);deepIssues.push(...le.errors.map(code=>({code,detail:"LE handoff violated the trusted qualification contract."})));
  const valid=base.valid&&deepIssues.length===0;
  const detail:CAProfileAssessment={...base,valid,deepIssues,holds:[...new Set(holds)],authenticatedLE:le.authenticatedLE};
  const status=!valid?"INVALID":holds.length?"INDETERMINATE":"VALID";
  return {status:status as "VALID"|"INVALID"|"INDETERMINATE",detail,failures:[...base.issues.map(i=>i.code),...deepIssues.map(i=>i.code),...holds],
    limitations:["Structural review only; not a determination of law or fact. Authority classification, scope, currency and merits require independent professional review.",...holds]};
}
export function createCAProfile(resolver?:ResolveAuthenticatedLE):DomainProfile<"CA",typeof CA_PROFILE_VERSION,CAProfileInput,CAProfileReview>{
 return {id:"CA",version:CA_PROFILE_VERSION,
  validate(context:DomainProfileContext<CAProfileInput>):CAProfileReview {
    return reviewProfile("CA",CA_PROFILE_VERSION,context,refs,(domain,declaredRefs)=>assess(JSON.parse(canonicalize(context.core)) as CoreOutputEnvelope,domain,declaredRefs,resolver));
  }};
}
/** Safe default: no trusted LE runtime connection; independent qualification remains a HOLD. */
export const caProfile=createCAProfile();
