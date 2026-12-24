/** Synthetic production QA adapter. No transfer, release, legal or merits authorization. */
import { createHash, type KeyObject } from "node:crypto";
import { verifyLineage } from "../../validation/audit-lineage.js";
import { restoreSignedSnapshot } from "../../validation/signed-snapshot-audit.js";
import type { SignedAudit } from "../../validation/signed-audit.js";
import { attachCoreDigest, asCoreAuditRef, asCoreEvaluationId, asCoreEvidenceRef,
  CoreOutputStatus, validateCoreBoundary } from "../../core/contract/index.js";
import { digest, canonicalize } from "../../validation/canonical.js";
import { evaluateEDProduction, type EDProductionRecord, type EDProductionContext } from "./ed-production.js";

type JSONContext = Omit<EDProductionContext,"collectedItemIds"|"representationRefs"|"transformationRefs"|"redactionIds"|"sourceRecordIds"|"exceptionIds"|"requestIds"> & {
  collectedItemIds:readonly string[]; representationRefs:readonly string[]; transformationRefs:readonly string[];
  redactionIds:readonly string[]; sourceRecordIds:readonly string[]; exceptionIds:readonly string[]; requestIds:readonly string[];
};
export type ScopeDecision = "INCLUDED"|"EXCLUDED"|"UNRESOLVED";
export interface InventoryRow {
  readonly sourceItemId:string; readonly decision:ScopeDecision; readonly sourceRecordId:string;
  /** Reviewer-provided reason, not a privilege finding. */
  readonly reason:string;
}
export interface Artifact {
  readonly productionItemId:string;readonly representationRef:string;readonly sha256:string;readonly base64:string;
}
export interface ProductionQAInput {
  readonly schema:"TMO_ED_PRODUCTION_REVIEW_V1";readonly matterId:string;readonly revisionId:string;
  readonly previousReviewDigest:string|null;readonly cutoff:string;
  readonly production:EDProductionRecord;readonly context:JSONContext;
  readonly inventory:readonly InventoryRow[];readonly artifacts:readonly Artifact[];
}
type Finding={code:string;status:"INVALID"|"INDETERMINATE";ref?:string};
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const HEX=/^[a-f0-9]{64}$/;
const sha=(x:Buffer)=>createHash("sha256").update(x).digest("hex");
const validTime=(x:string)=>typeof x==="string"&&Number.isFinite(Date.parse(x))&&new Date(x).toISOString()===x;
const exists=(x:unknown)=>typeof x==="string"&&ID.test(x);
const distinct=(x:readonly string[])=>new Set(x).size===x.length;
const setFields=["collectedItemIds","representationRefs","transformationRefs","redactionIds","sourceRecordIds","exceptionIds","requestIds"] as const;

export function evaluateProductionQA(input:ProductionQAInput){
  // Snapshot JSON only. All values passed to Core and ED are derived from this exact snapshot.
  const serialized=canonicalize(input);
  if(Buffer.byteLength(serialized)>96*1024)throw Error("Synthetic QA input exceeds bound");
  const x=JSON.parse(serialized) as ProductionQAInput;
  if(x.schema!=="TMO_ED_PRODUCTION_REVIEW_V1"||!exists(x.matterId)||!exists(x.revisionId)||!validTime(x.cutoff)||
     (x.previousReviewDigest!==null&&!HEX.test(x.previousReviewDigest)))throw Error("Invalid review envelope");
  const findings:Finding[]=[];
  function report(code:string,status:Finding["status"],ref?:string){findings.push(ref===undefined?{code,status}:{code,status,ref})}
  const ctx=x.context,p=x.production;
  if(ctx.matterId!==x.matterId||p.matterId!==x.matterId)report("CROSS_MATTER","INVALID");
  for(const field of setFields){const a=ctx[field];if(!Array.isArray(a)||!distinct(a)||a.some(v=>!exists(v)))report("MALFORMED_OR_DUPLICATE_CONTEXT","INVALID",field)}
  if(!Array.isArray(x.inventory)||!Array.isArray(x.artifacts)||x.inventory.length>200||x.artifacts.length>200)throw Error("Inventory bound exceeded");
  if(p.producedAt&&(!validTime(p.producedAt)||Date.parse(p.producedAt)>Date.parse(x.cutoff)))report("PRODUCTION_AFTER_CUTOFF_OR_UNKNOWN","INDETERMINATE");
  const edContext={...ctx,...Object.fromEntries(setFields.map(k=>[k,new Set(ctx[k])]))} as unknown as EDProductionContext;
  const production=evaluateEDProduction(p,edContext);
  if(production.status==="INVALID")report("ED_PRODUCTION_INVALID","INVALID",p.id);
  else if(production.status!=="PRODUCED")report("ED_PRODUCTION_UNRESOLVED","INDETERMINATE",p.id);
  if(!x.inventory.length)report("INVENTORY_UNESTABLISHED","INDETERMINATE");
  if(!distinct(x.inventory.map(r=>r.sourceItemId)))report("DUPLICATE_INVENTORY_DECISION","INVALID");
  if(!distinct(x.artifacts.map(a=>a.productionItemId)))report("DUPLICATE_ARTIFACT","INVALID");
  if(!distinct(ctx.items.map(a=>a.id)))report("DUPLICATE_PRODUCTION_ITEM","INVALID");
  const items=ctx.items.filter(a=>a.productionId===p.id);
  const itemById=new Map(items.map(a=>[a.id,a]));
  for(const row of x.inventory){
    if(!ctx.collectedItemIds.includes(row.sourceItemId)||!ctx.sourceRecordIds.includes(row.sourceRecordId))report("UNBOUND_INVENTORY","INVALID",row.sourceItemId);
    if(!["INCLUDED","EXCLUDED","UNRESOLVED"].includes(row.decision)||typeof row.reason!=="string"||!row.reason.trim())report("UNRESOLVED_INVENTORY_REASON","INDETERMINATE",row.sourceItemId);
    const produced=items.some(i=>i.collectedItemId===row.sourceItemId);
    if(row.decision==="INCLUDED"&&!produced)report("MISSING_EXPECTED_ITEM","INDETERMINATE",row.sourceItemId);
    if(row.decision==="EXCLUDED"&&produced)report("EXCLUDED_ITEM_PRODUCED","INVALID",row.sourceItemId);
    if(row.decision==="UNRESOLVED")report("REVIEW_UNRESOLVED","INDETERMINATE",row.sourceItemId);
  }
  for(const id of ctx.collectedItemIds)if(!x.inventory.some(r=>r.sourceItemId===id))report("INVENTORY_COVERAGE_UNKNOWN","INDETERMINATE",id);
  for(const item of items){
    if(!x.inventory.some(r=>r.sourceItemId===item.collectedItemId&&r.decision==="INCLUDED"))report("PRODUCTION_WITHOUT_INCLUDED_DECISION","INVALID",item.id);
    if(!x.artifacts.some(a=>a.productionItemId===item.id))report("ARTIFACT_NOT_OBSERVED","INDETERMINATE",item.id);
  }
  for(const a of x.artifacts){
    const item=itemById.get(a.productionItemId);
    if(!item||item.representationRef!==a.representationRef){report("ARTIFACT_WRONG_LINEAGE","INVALID",a.productionItemId);continue}
    if(typeof a.base64!=="string"||typeof a.sha256!=="string"||!HEX.test(a.sha256)||a.base64.length>64*1024){report("ARTIFACT_MALFORMED","INVALID",a.productionItemId);continue}
    const bytes=Buffer.from(a.base64,"base64");
    if(bytes.length===0||bytes.toString("base64")!==a.base64||sha(bytes)!==a.sha256)report("ARTIFACT_DIGEST_MISMATCH","INVALID",a.productionItemId);
  }
  // A Bates locator is not an artifact identity. Validate only explicit comparable locator syntax.
  const ranges: {prefix:string;first:bigint;last:bigint;id:string}[]=[];
  for(const item of items){
    if(!item.batesStart&&!item.batesEnd){report("BATES_UNESTABLISHED","INDETERMINATE",item.id);continue}
    const a=/^([A-Za-z_-]*)([0-9]{1,18})$/.exec(item.batesStart??""),b=/^([A-Za-z_-]*)([0-9]{1,18})$/.exec(item.batesEnd??"");
    if(!a||!b||a[1]!==b[1]||a[2]!.length!==b[2]!.length){report("BATES_RANGE_UNCOMPARABLE","INDETERMINATE",item.id);continue}
    const first=BigInt(a[2]!),last=BigInt(b[2]!);
    if(first>last){report("BATES_RANGE_REVERSED","INVALID",item.id);continue}
    if(ranges.some(r=>r.prefix===a[1]&&r.first<=last&&first<=r.last))report("BATES_RANGE_OVERLAP","INVALID",item.id);
    ranges.push({prefix:a[1]!,first,last,id:item.id});
  }
  // Report duplicate content as a review limitation, not independent evidence or automatic deduplication.
  const groups=new Map<string,string[]>();
  for(const a of x.artifacts){const list=groups.get(a.sha256)??[];groups.set(a.sha256,[...list,a.productionItemId])}
  const duplicateContent=[...groups.values()].filter(g=>g.length>1);
  const status=findings.some(f=>f.status==="INVALID")?"INVALID":findings.length?"INDETERMINATE":"VALID";
  const requestDigest=digest(x), refs=[...new Set([...ctx.sourceRecordIds,...items.map(i=>i.id),...x.artifacts.map(a=>a.representationRef)])];
  const core=attachCoreDigest({contract:"TMO_CORE_OUTPUT",contractVersion:"1.0.0",
    evaluationId:asCoreEvaluationId("ed-"+requestDigest.slice(0,24)),auditRef:asCoreAuditRef("ed-revision-"+x.revisionId),
    status:status==="INVALID"?CoreOutputStatus.INVALID:status==="INDETERMINATE"?CoreOutputStatus.INDETERMINATE:CoreOutputStatus.VALID,
    generatedAt:x.cutoff,limitations:findings.map(f=>f.code+(f.ref?":"+f.ref:"")),
    assertions:[{id:"production-review-observation",kind:status==="VALID"?"OBSERVATION":"UNCERTAINTY",
      statement:"Structural checks of the supplied production inventory, manifest and observed bytes; no finding of corpus completeness or legal sufficiency.",
      evidence:refs.filter(exists).map(asCoreEvidenceRef),
      confidence:status==="VALID"?{status:"ESTABLISHED",basis:"DERIVED"}:{status:"UNDETERMINED",reason:"Production QA exceptions remain"}}]});
  const boundary=validateCoreBoundary(core);
  if(boundary.status!==status)throw Error("Core boundary disagrees with derived QA result");
  const packet={schema:"TMO_ED_REVIEW_PACKET_V1",revisionId:x.revisionId,previousReviewDigest:x.previousReviewDigest,
    requestDigest,core,production,findings,duplicateContent,status,
    disposition:status==="VALID"?"REVIEW_READY":status==="INVALID"?"REJECTED":"HOLD_FOR_REVIEW",
    authorization:"NOT_AUTHORIZED",scope:"SUPPLIED_SYNTHETIC_EXPORT_ONLY",cutoff:x.cutoff} as const;
  return {...packet,reviewDigest:digest(packet)};
}

/** Compare only explicit same-ID production items. Locators do not establish continuity of bytes. */
export function compareProductionRevisions(previous:ProductionQAInput,next:ProductionQAInput){
  const a=evaluateProductionQA(previous),b=evaluateProductionQA(next);
  if(next.previousReviewDigest!==a.reviewDigest||previous.matterId!==next.matterId||
     previous.production.id!==next.production.id||previous.revisionId===next.revisionId||
     Date.parse(next.cutoff)<Date.parse(previous.cutoff))throw Error("Revision linkage unresolved");
  const byId=(x:ProductionQAInput)=>new Map(x.artifacts.map(artifact=>[artifact.productionItemId,artifact]));
  const aa=byId(previous),bb=byId(next);
  if(aa.size!==previous.artifacts.length||bb.size!==next.artifacts.length)throw Error("Duplicate revision identities");
  const revisions=[...new Set([...aa.keys(),...bb.keys()])].sort().map(id=>{
    const left=aa.get(id),right=bb.get(id);
    const l=previous.context.items.find(x=>x.id===id),r=next.context.items.find(x=>x.id===id);
    const sameLocator=Boolean(l?.batesStart&&l.batesEnd&&r?.batesStart===l.batesStart&&r.batesEnd===l.batesEnd);
    return {id,change:!left?"ADDED":!right?"REMOVED":left.sha256!==right.sha256?"CONTENT_CHANGED":"SAME_DIGEST",
      sameLocator,previousDigest:left?.sha256??null,nextDigest:right?.sha256??null};
  });
  return {previousReviewDigest:a.reviewDigest,nextReviewDigest:b.reviewDigest,revisions};
}
/** Independent signer-bound exact-order and semantic replay. Inputs must be retained separately. */
export function verifyProductionReviewHistory(records:readonly SignedAudit[],inputs:readonly ProductionQAInput[],
  trust:{chainId:string;lineageKey:KeyObject;snapshotKey:KeyObject;expectedHead:string}) {
  try {
    // Separate trusted public key material is necessary for the two signature roles;
    // distinct keys alone do not establish independent human or organizational custody.
    if(trust.lineageKey.type!=="public"||trust.snapshotKey.type!=="public"||
       trust.lineageKey.asymmetricKeyType!=="ed25519"||trust.snapshotKey.asymmetricKeyType!=="ed25519"||
       trust.lineageKey.equals(trust.snapshotKey))return false;
    if(records.length===0||records.length!==inputs.length||!verifyLineage(records,trust.chainId,trust.lineageKey,trust.expectedHead))return false;
    const seen=new Set<string>();let previous:ProductionQAInput|undefined;
    for(let i=0;i<inputs.length;i++){
      const x=inputs[i]!;
      if(seen.has(x.revisionId)||(!previous&&x.previousReviewDigest!==null))return false;
      if(previous)compareProductionRevisions(previous,x);
      const s=restoreSignedSnapshot(JSON.parse(records[i]!.payload).data,trust.snapshotKey);
      if(!s||canonicalize(s.value)!==canonicalize(evaluateProductionQA(x)))return false;
      seen.add(x.revisionId);previous=x;
    }
    return true;
  } catch{return false;}
}
