// Independent installed-package consumer: no private keys retained or external calls.
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {canonicalize,digest,signAudit,signSnapshot,appendAudit,advanceCheckpoint,SqliteAuditHistory,SqliteCheckpointStore,AuditRuntimeWriter} from '@jamiekinney/tmo-validation';
import {computeLEReviewRegistryDigest,deriveLEProofContext,consumeLEContextProof,leProofCheckpointSnapshot,LE_CONTEXT_PROOF_SCHEMA,LE_PROFILE_VERSION} from '@jamiekinney/tmo-validation/profiles/le';
const k=()=>generateKeyPairSync('ed25519'),actor=k(),policySigner=k(),reviewSigner=k(),auditSigner=k(),lineage=k(),snapshot=k(),sources=[k(),k()];
const cutoff='2026-12-24T12:00:00.000Z',from='2026-12-24T11:00:00.000Z',through='2026-12-24T13:00:00.000Z';
const request={schema:'TMO_LE_REVIEW_REQUEST_V1',matterId:'installed-synthetic',propositionId:'prop',purposeId:'review',actorId:'actor',role:'reviewer',action:'review',scope:'matter',cutoff,factors:[{id:'fact',valueDigest:digest(true)}],output:'INFORMATION'};
const policy=signAudit({schema:'TMO_LE_REVIEW_POLICY_V1',matterId:request.matterId,propositionId:request.propositionId,purposeId:request.purposeId,actorId:request.actorId,role:request.role,action:request.action,scopes:[request.scope],validFrom:from,validThrough:through,factors:[{id:'fact',classification:'PERMITTED',relevant:true}]},policySigner.privateKey);
const evidence=sources.map((source,i)=>{const bytes=Buffer.from(canonicalize({schema:'TMO_LE_OBSERVED_FACT_V1',matterId:request.matterId,propositionId:request.propositionId,factorId:'fact',value:true}));
return {observedBytesBase64:bytes.toString('base64'),receipt:signAudit({schema:'TMO_LE_EVIDENCE_RECEIPT_V1',sourceId:'source'+i,receiptId:'receipt'+i,matterId:request.matterId,propositionId:request.propositionId,factorId:'fact',valueDigest:digest(true),kind:'SUBSTANTIVE',artifactDigest:createHash('sha256').update(bytes).digest('hex'),observedAt:from,capturedAt:from},source.privateKey)};});
const humanReview=signAudit({schema:'TMO_LE_HUMAN_REVIEW_V1',matterId:request.matterId,cutoff,requestDigest:digest(request),available:true,reviewable:true},reviewSigner.privateKey);
const registry={policyKey:policySigner.publicKey,reviewKey:reviewSigner.publicKey,auditKey:auditSigner.publicKey,sources:sources.map((k,i)=>({sourceId:'source'+i,originId:'origin'+i,key:k.publicKey}))};
const registryDigest=computeLEReviewRegistryDigest(registry);
const audit=signAudit({schema:'TMO_LE_REVIEW_AUDIT_V1',matterId:request.matterId,cutoff,requestDigest:digest(request),policyDigest:digest(policy),reviewDigest:digest(humanReview),registryDigest,evidenceDigests:evidence.map(digest).sort()},auditSigner.privateKey);
const input={request,policy,evidence,humanReview,audit};
const dir=mkdtempSync(join(tmpdir(),'installed-le-context-')),history=new SqliteAuditHistory(join(dir,'history.sqlite')),checkpoint=new SqliteCheckpointStore(join(dir,'anchor.sqlite')),replayStore=new SqliteCheckpointStore(join(dir,'replay.sqlite'));
let reopened;
try{
const trust={review:{...registry,expectedPolicyDigest:digest(policy),expectedReviewDigest:digest(humanReview),expectedAuditDigest:digest(audit),expectedRegistryDigest:registryDigest},actor:{grantId:'grant',actorId:request.actorId,actorKey:actor.publicKey,matterId:request.matterId,propositionId:request.propositionId,purposeId:request.purposeId,role:request.role,action:request.action,scope:request.scope,policyVersion:'policy-v1',policyDigest:digest(policy),profileVersion:LE_PROFILE_VERSION,validFrom:from,validThrough:through},now:()=>'2026-12-24T12:02:00.000Z',maxLifetimeMs:300000,chainId:'installed-context-proof',history,checkpoint,replayStore,lineageKey:lineage.publicKey,snapshotKey:snapshot.publicKey};
const context=deriveLEProofContext(input,{issuedAt:'2026-12-24T12:01:00.000Z',expiresAt:'2026-12-24T12:04:00.000Z',replayId:'b'.repeat(32)},trust);
assert.ok(context);assert.equal(context.obligations.length,19);assert.equal(context.evidence.length,2);
const rec=appendAudit(trust.chainId,0,null,signSnapshot(leProofCheckpointSnapshot(context),snapshot.privateKey),lineage.privateKey),head=digest(rec);
assert.equal(new AuditRuntimeWriter(history).initialize(rec,{chainId:trust.chainId,lineageKey:lineage.publicKey,snapshotKey:snapshot.publicKey,expectedGenesisHead:head}).status,'COMMITTED');
assert.equal(await advanceCheckpoint([rec],trust.chainId,lineage.publicKey,head,checkpoint),true);
const proof={schema:LE_CONTEXT_PROOF_SCHEMA,context,checkpoint:{chainId:trust.chainId,length:1,head}};
const forged=signAudit({...proof,context:{...context,scope:'other'}},actor.privateKey);
assert.equal((await consumeLEContextProof(forged,input,trust)).status,'REJECTED');
const good=signAudit(proof,actor.privateKey),verified=await consumeLEContextProof(good,input,trust);
assert.equal(verified.status,'CONSUMED_FOR_REVIEW');assert.equal(verified.authorization,'NOT_AUTHORIZED');
reopened=new SqliteCheckpointStore(join(dir,'replay.sqlite'));
assert.equal((await consumeLEContextProof(good,input,{...trust,replayStore:reopened})).status,'REJECTED');
console.log('Installed V2 context proof: signed scope substitution, all 19 obligations, exact checkpoint, one-time claim, reopened-store replay and no action authorization verified');
}finally{reopened?.close();replayStore.close();checkpoint.close();history.close();rmSync(dir,{recursive:true,force:true});}
