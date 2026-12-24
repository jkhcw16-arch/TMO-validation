/** Context-bound proof redemption. Cryptographic integrity and review eligibility
 * do not establish factual truth, legal authority, or permission to act. */
import { createHash, KeyObject } from "node:crypto";
import { types } from "node:util";
import { canonicalize, digest } from "../../validation/canonical.js";
import { authenticateAuditPayload, type SignedAudit } from "../../validation/signed-audit.js";
import { AuditRuntime } from "../../validation/audit-runtime.js";
import { SqliteAuditHistory } from "../../validation/sqlite-audit-history.js";
import type { AuditCheckpoint, CheckpointStore } from "../../validation/audit-checkpoint.js";
import { checkAuditRecordLimits, DEFAULT_AUDIT_RUNTIME_LIMITS } from "../../validation/audit-runtime-limits.js";
import { Status } from "../../validation/result.js";
import { LE_PROFILE_ID, LE_PROFILE_VERSION, type LEGuardResult, type LEProofObligationResult } from "./le-profile.types.js";
import { qualifyLEReview, type LEBoundReviewInput, type LEReviewTrust } from "./le-bound-review.js";
import { LE_PROOF_OBLIGATIONS, validateGuardProofConsistency } from "./le-profile.proofs.js";

export const LE_CONTEXT_PROOF_SCHEMA="TMO_LE_CONTEXT_BOUND_PROOF_V2" as const;
export const LE_CONTEXT_PROOF_AUDIT_SCHEMA="TMO_LE_CONTEXT_PROOF_CHECKPOINT_V2" as const;
export const LE_CONTEXT_PROOF_VERSION="2.0.0" as const;
const REPLAY_PREFIX="LE-PROOF-V2-REPLAY:";
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, HEX=/^[a-f0-9]{64}$/, NONCE=/^[a-f0-9]{32,64}$/;
const id=(v:unknown):v is string=>typeof v==="string"&&ID.test(v);
const hex=(v:unknown):v is string=>typeof v==="string"&&HEX.test(v);
const instant=(v:unknown):v is string=>typeof v==="string"&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;
const exact=(v:unknown,keys:readonly string[]):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const publicEd=(v:unknown):v is KeyObject=>!!v&&typeof v==="object"&&!types.isProxy(v)&&v instanceof KeyObject&&v.type==="public"&&v.asymmetricKeyType==="ed25519";
const limits={...DEFAULT_AUDIT_RUNTIME_LIMITS,maxRecordBytes:640*1024,maxStringBytes:128*1024,maxArrayLength:128,maxObjectKeys:128,maxDepth:18,maxNodes:20000};
function data<T>(v:T):T{
 if(checkAuditRecordLimits(v,limits).status!=="WITHIN_LIMITS")throw Error("MALFORMED_OR_OVERSIZED_DATA");
 // The limits walker excludes proxies, sparse/accessor data and cycles.
 // Reject array subclasses as at the V1 proof boundary, including forged iterators.
 const plain=(o:unknown):void=>{
  if(o===null||typeof o!=="object")return;
  if(Array.isArray(o)&&Object.getPrototypeOf(o)!==Array.prototype)throw Error("ARRAY_SUBCLASS");
  for(const k of Reflect.ownKeys(o)){if(k==="length"&&Array.isArray(o))continue;plain(Object.getOwnPropertyDescriptor(o,k)!.value);}
 };
 plain(v);
 return JSON.parse(canonicalize(v)) as T;
}
function frozen<T>(x:T):T{
 if(x&&typeof x==="object"){for(const v of Object.values(x))frozen(v);Object.freeze(x);}
 return x;
}
const same=(a:unknown,b:unknown)=>canonicalize(a)===canonicalize(b);
const fingerprint=(k:KeyObject)=>createHash("sha256").update(k.export({type:"spki",format:"der"})).digest("hex");
function cp(v:unknown):v is AuditCheckpoint{
 return exact(v,["length","head"])&&typeof v.length==="number"&&Number.isSafeInteger(v.length)&&v.length>0&&v.length<=DEFAULT_AUDIT_RUNTIME_LIMITS.maxHistoryRecords&&hex(v.head);
}
/** A grant is an independently authenticated operator/session mapping, NOT
 * supplied by the proof presenter. Its version is bound to the pinned policy
 * envelope digest; V1 policy envelopes did not contain a version string. */
export interface LEContextActorGrant {
 readonly grantId:string;readonly actorId:string;readonly actorKey:KeyObject;
 readonly matterId:string;readonly propositionId:string;readonly purposeId:string;
 readonly role:string;readonly action:string;readonly scope:string;
 readonly policyVersion:string;readonly policyDigest:string;readonly profileVersion:typeof LE_PROFILE_VERSION;
 readonly validFrom:string;readonly validThrough:string;
}
export interface LEProofIssuance {
 readonly issuedAt:string;readonly expiresAt:string;readonly replayId:string;
}
export interface LEContextProofTrust {
 readonly review:LEReviewTrust;readonly actor:LEContextActorGrant;
 /** Trusted runtime clock; caller-supplied request time is never used as now. */
 readonly now:()=>string;readonly maxLifetimeMs:number;
 readonly chainId:string;readonly history:SqliteAuditHistory;
 readonly lineageKey:KeyObject;readonly snapshotKey:KeyObject;
 /** Independent current checkpoint and durable atomic replay authority.
  * They must not be rolled back with local history. */
 readonly checkpoint:Pick<CheckpointStore,"read">;
 readonly replayStore:CheckpointStore;
}
export interface LEEvidenceBinding {
 readonly receiptId:string;readonly sourceId:string;readonly factorId:string;
 readonly artifactDigest:string;readonly envelopeDigest:string;
}
export interface LEProofContext extends LEProofIssuance {
 readonly profileId:typeof LE_PROFILE_ID;readonly profileVersion:typeof LE_PROFILE_VERSION;readonly proofVersion:typeof LE_CONTEXT_PROOF_VERSION;
 readonly inputDigest:string;readonly requestDigest:string;readonly reviewResultDigest:string;
 readonly actorId:string;readonly actorKeyDigest:string;readonly grantId:string;readonly grantDigest:string;readonly role:string;readonly action:string;readonly scope:string;
 readonly matterId:string;readonly propositionId:string;readonly purposeId:string;readonly cutoff:string;
 readonly evidence:readonly LEEvidenceBinding[];
 readonly policyVersion:string;readonly policyDigest:string;readonly humanReviewDigest:string;readonly reviewAuditDigest:string;readonly registryDigest:string;
 readonly obligations:readonly LEProofObligationResult[];readonly guards:readonly LEGuardResult[];
}
export interface LEContextBoundProof {
 readonly schema:typeof LE_CONTEXT_PROOF_SCHEMA;
 readonly context:LEProofContext;
 readonly checkpoint:AuditCheckpoint&{readonly chainId:string};
}
export type LEContextProofOutcome=
 | {readonly status:"CONSUMED_FOR_REVIEW";readonly proofDigest:string;readonly contextDigest:string;readonly checkpoint:AuditCheckpoint;readonly authorization:"NOT_AUTHORIZED"}
 | {readonly status:"HOLD"|"REJECTED";readonly reason:string;readonly authorization:"NOT_AUTHORIZED"};
type ReviewContextTrust=Pick<LEContextProofTrust,"actor"|"review"|"now"|"maxLifetimeMs">;
const denied=(status:"HOLD"|"REJECTED",reason:string):LEContextProofOutcome=>frozen({status,reason,authorization:"NOT_AUTHORIZED" as const});
/** Derive the only signable candidate context from actual inputs, version pins
 * and current independently granted authority. Structural rows alone cannot
 * create a context. This is a preparation helper, not proof acceptance. */
export function deriveLEProofContext(input:LEBoundReviewInput,issuance:LEProofIssuance,t:ReviewContextTrust):LEProofContext|null{
 try{
  const x=data(input),i=data(issuance),g=t.actor,r=x.request;
  if(!exact(i,["issuedAt","expiresAt","replayId"])||!instant(i.issuedAt)||!instant(i.expiresAt)||typeof i.replayId!=="string"||!NONCE.test(i.replayId))return null;
  const now=t.now();
  if(!instant(now)||!Number.isSafeInteger(t.maxLifetimeMs)||t.maxLifetimeMs<1||t.maxLifetimeMs>86400000||i.issuedAt>now||i.expiresAt<=now||
   Date.parse(i.expiresAt)-Date.parse(i.issuedAt)>t.maxLifetimeMs||i.issuedAt<r.cutoff)return null;
  if(!g||!publicEd(g.actorKey)||![g.grantId,g.actorId,g.matterId,g.propositionId,g.purposeId,g.role,g.action,g.scope,g.policyVersion].every(id)||
   !hex(g.policyDigest)||g.policyDigest!==t.review.expectedPolicyDigest||g.profileVersion!==LE_PROFILE_VERSION||!instant(g.validFrom)||!instant(g.validThrough)||
   i.issuedAt<g.validFrom||i.expiresAt>g.validThrough||
   g.actorId!==r.actorId||g.matterId!==r.matterId||g.propositionId!==r.propositionId||g.purposeId!==r.purposeId||g.role!==r.role||g.action!==r.action||g.scope!==r.scope)return null;
  if([t.review.policyKey,t.review.reviewKey,t.review.auditKey,...t.review.sources.map(s=>s.key)].some(k=>!publicEd(k)||k.equals(g.actorKey)))return null;
  const review=qualifyLEReview(x,t.review);
  if(review.status!==Status.VALID||review.disposition!=="REVIEW"||!review.requestDigest||!review.policyDigest||!review.reviewDigest||!review.auditDigest||!review.registryDigest||
   !validateGuardProofConsistency(review.guards,review.proof).consistent)return null;
  // V1 evaluates policy at evidence cutoff; require it to remain current
  // throughout the proof's issuance window as well.
  const p=authenticateAuditPayload(x.policy,t.review.policyKey,limits)?.payload as Record<string,unknown>|undefined;
  if(!p||!instant(p.validFrom)||!instant(p.validThrough)||i.issuedAt<p.validFrom||i.expiresAt>p.validThrough)return null;
  const obligations=review.proof.guards.flatMap(g=>g.obligations);
  const required=Object.values(LE_PROOF_OBLIGATIONS).flat();
  if(obligations.length!==required.length||required.some(o=>obligations.filter(row=>row.obligation===o&&row.status===Status.VALID).length!==1))return null;
  const evidence:LEEvidenceBinding[]=[];
  for(const e of x.evidence){
   // V1 already authenticates every receipt and its artifact bytes. Decode
   // again against the pinned source registry to bind explicit identifiers.
   const hint=JSON.parse(e.receipt.payload) as Record<string,unknown>;
   const source=t.review.sources.find(s=>s.sourceId===hint.sourceId);
   const v=source?authenticateAuditPayload(e.receipt,source.key,limits)?.payload:undefined;
   if(!v||typeof v!=="object"||Array.isArray(v))return null;
   const a=v as Record<string,unknown>;
   if(!id(a.receiptId)||!id(a.sourceId)||!id(a.factorId)||!hex(a.artifactDigest))return null;
   evidence.push({receiptId:a.receiptId,sourceId:a.sourceId,factorId:a.factorId,artifactDigest:a.artifactDigest,envelopeDigest:digest(e)});
  }
  evidence.sort((a,b)=>a.receiptId<b.receiptId?-1:a.receiptId>b.receiptId?1:0);
  if(new Set(evidence.map(e=>e.receiptId)).size!==evidence.length)return null;
  return frozen({profileId:LE_PROFILE_ID,profileVersion:LE_PROFILE_VERSION,proofVersion:LE_CONTEXT_PROOF_VERSION,inputDigest:digest(x),requestDigest:review.requestDigest,reviewResultDigest:review.resultDigest,
   actorId:g.actorId,actorKeyDigest:fingerprint(g.actorKey),grantId:g.grantId,grantDigest:digest({grantId:g.grantId,actorId:g.actorId,actorKeyDigest:fingerprint(g.actorKey),matterId:g.matterId,propositionId:g.propositionId,purposeId:g.purposeId,role:g.role,action:g.action,scope:g.scope,policyVersion:g.policyVersion,policyDigest:g.policyDigest,profileVersion:g.profileVersion,validFrom:g.validFrom,validThrough:g.validThrough}),role:g.role,action:g.action,scope:g.scope,matterId:r.matterId,propositionId:r.propositionId,purposeId:r.purposeId,cutoff:r.cutoff,
   evidence,policyVersion:g.policyVersion,policyDigest:review.policyDigest,humanReviewDigest:review.reviewDigest,reviewAuditDigest:review.auditDigest,registryDigest:review.registryDigest,
   issuedAt:i.issuedAt,expiresAt:i.expiresAt,replayId:i.replayId,obligations,guards:review.guards});
 }catch{return null;}
}
/** An independent audit/snapshot signer must derive the context from trusted
 * source data before signing this value. A caller-provided context is not itself authority. */
export function leProofCheckpointSnapshot(context:LEProofContext){
 return frozen({schema:LE_CONTEXT_PROOF_AUDIT_SCHEMA,contextDigest:digest(data(context))});
}
async function checkpointMatches(t:LEContextProofTrust,b:AuditCheckpoint):Promise<boolean>{
 const current=data(await t.checkpoint.read(t.chainId));
 const local=t.history.readCheckpoint(t.chainId);
 return cp(current)&&same(current,b)&&cp(local)&&same(local,b);
}
/** Authenticate and redeem a review-eligible proof exactly once. All input and
 * signed context is detached before asynchronous reads. The replay authority
 * must be durably independent from restored runtime history and use atomic CAS.
 * A lost CAS acknowledgement or changed checkpoint after redemption yields HOLD;
 * the replay ID remains consumed when the CAS may have succeeded. */
export async function consumeLEContextProof(signed:unknown,input:LEBoundReviewInput,t:LEContextProofTrust):Promise<LEContextProofOutcome>{
 try{
  const x=data(input),envelope=data(signed);
  if(!publicEd(t.actor.actorKey)||!publicEd(t.lineageKey)||!publicEd(t.snapshotKey)||!id(t.chainId)||t.chainId.startsWith(REPLAY_PREFIX)||
   t.lineageKey.equals(t.snapshotKey)||[t.actor.actorKey,t.review.policyKey,t.review.reviewKey,t.review.auditKey,...t.review.sources.map(s=>s.key)].some(k=>!publicEd(k)||k.equals(t.lineageKey)||k.equals(t.snapshotKey)))
   return denied("HOLD","TRUST_OR_SIGNER_SEPARATION_INVALID");
  if(!exact(envelope,["version","payload","digest","signature"])||typeof envelope.payload!=="string"||Buffer.byteLength(envelope.payload)>64*1024)return denied("REJECTED","PROOF_ENVELOPE_MALFORMED");
  const a=authenticateAuditPayload(envelope,t.actor.actorKey,limits)?.payload;
  if(!exact(a,["schema","context","checkpoint"])||a.schema!==LE_CONTEXT_PROOF_SCHEMA||!a.context||typeof a.context!=="object"||Array.isArray(a.context)||
   !exact(a.checkpoint,["chainId","length","head"])||a.checkpoint.chainId!==t.chainId)
   return denied("REJECTED","ACTOR_SIGNATURE_OR_CONTEXT_INVALID");
  const c=a.context as Record<string,unknown>,b={length:a.checkpoint.length,head:a.checkpoint.head};
  if(!cp(b)||!instant(c.issuedAt)||!instant(c.expiresAt)||typeof c.replayId!=="string")return denied("REJECTED","CHECKPOINT_OR_ISSUANCE_MALFORMED");
  const independentlyDerived=deriveLEProofContext(x,{issuedAt:c.issuedAt,expiresAt:c.expiresAt,replayId:c.replayId},t);
  if(!independentlyDerived)return denied("HOLD","INDEPENDENT_AUTHORITY_TIME_OR_OBLIGATIONS_NOT_SATISFIED");
  if(!same(c,independentlyDerived))return denied("REJECTED","PROOF_CONTEXT_OR_OBLIGATIONS_MISMATCH");
  if(!await checkpointMatches(t,b))return denied("HOLD","CHECKPOINT_NOT_CURRENT");
  const reconstructed=new AuditRuntime(t.history).reconstruct({chainId:t.chainId,lineageKey:t.lineageKey,snapshotKey:t.snapshotKey,expectedHead:b.head});
  if(reconstructed.status!=="VERIFIED"||reconstructed.history.length!==b.length||!same(reconstructed.history.entries.at(-1)?.snapshot.value,leProofCheckpointSnapshot(independentlyDerived)))
   return denied("HOLD","AUTHENTICATED_CHECKPOINT_CONTEXT_MISMATCH");
  if(!await checkpointMatches(t,b))return denied("HOLD","CHECKPOINT_CHANGED");
  const fresh=()=>{const c=deriveLEProofContext(x,{issuedAt:independentlyDerived.issuedAt,expiresAt:independentlyDerived.expiresAt,replayId:independentlyDerived.replayId},t);return c!==null&&same(c,independentlyDerived);};
  if(!fresh())return denied("HOLD","PROOF_EXPIRED_BEFORE_REDEMPTION");
  // Scope replay uniqueness to stable actor identity, not grant, key or matter
  // (prevent reuse after key rotation or in another matter).
  const replayKey=REPLAY_PREFIX+digest({actorId:independentlyDerived.actorId,replayId:independentlyDerived.replayId});
  const proofDigest=digest(envelope),pin={length:1,head:proofDigest};
  if(await t.replayStore.read(replayKey)!==null)return denied("REJECTED","PROOF_REPLAY");
  if(await t.replayStore.compareAndSet(replayKey,null,pin)!==true)return denied("REJECTED","PROOF_REPLAY_OR_UNCONFIRMED_CLAIM");
  if(!same(data(await t.replayStore.read(replayKey)),pin)||!await checkpointMatches(t,b)||!fresh())return denied("HOLD","REPLAY_OR_CHECKPOINT_CONFIRMATION_FAILED");
  return frozen({status:"CONSUMED_FOR_REVIEW",proofDigest,contextDigest:digest(independentlyDerived),checkpoint:b,authorization:"NOT_AUTHORIZED"});
 }catch{return denied("HOLD","TRUST_HISTORY_OR_REPLAY_AUTHORITY_UNAVAILABLE");}
}
