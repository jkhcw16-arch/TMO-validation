import assert from 'node:assert/strict';
import {
  Status,
  validateTriangle,
  validateClosure,
  validateCode,
  validateThreshold,
  validateHalfTurn,
  digest,
  signAudit,
  verifyAudit,
  appendAudit,
  verifyLineage,
  advanceCheckpoint,
  SqliteCheckpointStore,
  initializeGenesis,
  AuditAnchorStore,
  verifyAnchoredCheckpoint,
  createImmutableSnapshot,
  verifyImmutableSnapshot,
  verifyFrozenSnapshot,
  signSnapshot,
  restoreSignedSnapshot,
  verifySignedSnapshot,
  SIGNED_SNAPSHOT_SCHEMA,
  SqliteAuditHistory,
  AuditRuntime,
  AuditRuntimeWriter,
  AUDIT_RUNTIME_VERSION,
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  validAuditRuntimeLimits,
  checkAuditRecordLimits,
  checkAuditHistoryLimits,
  checkAuditChainId
} from '@jamiekinney/tmo-validation';

import { generateKeyPairSync } from 'node:crypto';

import { CA_PROFILE_VERSION, caProfile, attachCoreDigest, CoreOutputStatus, asCoreEvaluationId, asCoreAuditRef, validateExigentReview, createLEAuditResolver } from '@jamiekinney/tmo-validation/profiles/ca';
import { LE_PROFILE_ID } from '@jamiekinney/tmo-validation/profiles/le';
assert.equal(CA_PROFILE_VERSION, '0.1.0-rc.3');
assert.equal(LE_PROFILE_ID, 'LE');
assert.equal(typeof validateExigentReview, 'function');
assert.equal(typeof createLEAuditResolver, 'function');
const caCore = attachCoreDigest({contract:'TMO_CORE_OUTPUT',contractVersion:'1.0.0',evaluationId:asCoreEvaluationId('smoke-ca'),auditRef:asCoreAuditRef('smoke-audit'),status:CoreOutputStatus.VALID,generatedAt:'2026-12-24T00:00:00.000Z',limitations:[],assertions:[]});
assert.equal(caProfile.validate({core:caCore,domain:{resources:[],bindings:[]}}).status, 'INDETERMINATE');
console.log('Installed CA profile and LE subpaths verified; missing qualification held.');

assert.equal(validateTriangle(['a','b','c'],[['a','b'],['b','c'],['c','a']]).status, Status.VALID);
assert.equal(validateClosure([0,0,0]).status, Status.VALID);
assert.equal(validateCode({composite:2n,primes:[2],roles:[1],mapping:new Map([[0,2]])}).status, Status.VALID);
assert.equal(validateThreshold(1,1,0).status, Status.VALID);
assert.equal(validateHalfTurn({angle:180,axis:'A',designatedAxis:'A',squareIsIdentity:true,preCode:2n,postCode:2n,invariantPreserved:true,domainComplete:true}).status, Status.VALID);
assert.equal(digest({a:1}).length,64);

const { privateKey, publicKey } = generateKeyPairSync('ed25519');

const audit = signAudit({ example: 1 }, privateKey);

assert.equal(verifyAudit(JSON.parse(JSON.stringify(audit)), publicKey), true);
assert.equal(verifyAudit({...audit, payload: '{}'}, publicKey), false);

const first = appendAudit('smoke', 0, null, { value: 1 }, privateKey);
const second = appendAudit('smoke', 1, first, { value: 2 }, privateKey);

assert.equal(verifyLineage([first, second], 'smoke', publicKey, digest(second)), true);
assert.equal(verifyLineage([first], 'smoke', publicKey, digest(second)), false);

const store = new SqliteCheckpointStore('checkpoint.db');

try {
  assert.equal(await advanceCheckpoint([first], 'smoke', publicKey, digest(first), store), true);
} finally {
  store.close();
}

const reopened = new SqliteCheckpointStore('checkpoint.db');

try {
  assert.equal(await advanceCheckpoint([first], 'smoke', publicKey, digest(first), reopened), false);
  assert.equal(await advanceCheckpoint([first, second], 'smoke', publicKey, digest(second), reopened), true);
} finally {
  reopened.close();
}

const local = new SqliteCheckpointStore('local.db');
const backend = new SqliteCheckpointStore('anchor.db');
const anchor = new AuditAnchorStore(backend);

const trust = {
  chainId: 'smoke',
  expectedHead: digest(first),
  publicKey
};

try {
  assert.equal(await initializeGenesis(first, trust, local), true);
  assert.equal(await initializeGenesis(first, trust, anchor), true);
  assert.equal(await initializeGenesis(first, trust, anchor), false);

  assert.equal(await verifyAnchoredCheckpoint([first], 'smoke', publicKey, local, anchor), true);

  assert.equal(await advanceCheckpoint([first, second], 'smoke', publicKey, digest(second), anchor), true);

  assert.equal(await verifyAnchoredCheckpoint([first], 'smoke', publicKey, local, anchor), false);

  assert.equal(await advanceCheckpoint([first, second], 'smoke', publicKey, digest(second), local), true);

  assert.equal(await verifyAnchoredCheckpoint([first, second], 'smoke', publicKey, local, anchor), true);
} finally {
  local.close();
  backend.close();
}

const source = { nested: { value: 1 }, items: [1, 2, 3] };
const snapshot = createImmutableSnapshot(source);
assert.equal(snapshot.digest, digest(source));
assert.equal(verifyImmutableSnapshot(snapshot), true);
assert.equal(Object.isFrozen(snapshot), true);
assert.equal(Object.isFrozen(snapshot.value), true);
assert.equal(Object.isFrozen(snapshot.value.nested), true);
assert.equal(Object.isFrozen(snapshot.value.items), true);
source.nested.value = 99;
assert.equal(snapshot.value.nested.value, 1);
assert.equal(verifyImmutableSnapshot(snapshot), true);
assert.equal(Reflect.set(snapshot.value.nested, 'value', 99), false);
assert.equal(verifyImmutableSnapshot({
  value: { nested: { value: 99 } },
  digest: snapshot.digest
}), false);
assert.throws(() => createImmutableSnapshot(Infinity));
assert.throws(() => createImmutableSnapshot(undefined));
const signedSource = { id: 'synthetic-smoke', status: 'INDETERMINATE', nested: { value: 42 }, limitations: ['Verification pending'] };
const signedSnapshot = signSnapshot(signedSource, privateKey);
assert.equal(SIGNED_SNAPSHOT_SCHEMA, 'TMO_SIGNED_SNAPSHOT_V1');
assert.equal(verifySignedSnapshot(signedSnapshot, publicKey), true);
const transported = JSON.parse(JSON.stringify(signedSnapshot));
const restored = restoreSignedSnapshot(transported, publicKey);
assert.ok(restored);
assert.deepEqual(restored.value, signedSource);
assert.equal(restored.digest, digest(signedSource));
assert.equal(verifyFrozenSnapshot(restored), true);
signedSource.nested.value = 999;
assert.equal(restored.value.nested.value, 42);
assert.equal(restoreSignedSnapshot({ ...transported, payload: '{}' }, publicKey), null);
const unauthorized = generateKeyPairSync('ed25519');
assert.equal(verifySignedSnapshot(signedSnapshot, unauthorized.publicKey), false);
const snapshotChain = 'snapshot-smoke';
const snapshotFirst = appendAudit(snapshotChain, 0, null, signSnapshot({ event: 0, value: 10 }, privateKey), privateKey);
const snapshotSecond = appendAudit(snapshotChain, 1, snapshotFirst, signSnapshot({ event: 1, value: 20 }, privateKey), privateKey);
const snapshotHistory = [snapshotFirst, snapshotSecond];
const snapshotHead = digest(snapshotSecond);
const snapshotTrust = { chainId: snapshotChain, expectedHead: digest(snapshotFirst), publicKey };
const snapshotLocal = new SqliteCheckpointStore('snapshot-local.db');
const snapshotBackend = new SqliteCheckpointStore('snapshot-anchor.db');
const snapshotAnchor = new AuditAnchorStore(snapshotBackend);
try {
  for (const target of [snapshotLocal, snapshotAnchor]) {
    assert.equal(await initializeGenesis(snapshotFirst, snapshotTrust, target), true);
    assert.equal(await advanceCheckpoint(snapshotHistory, snapshotChain, publicKey, snapshotHead, target), true);
  }
  assert.equal(await verifyAnchoredCheckpoint(snapshotHistory, snapshotChain, publicKey, snapshotLocal, snapshotAnchor), true);
  const reconstructed = snapshotHistory.map(record => restoreSignedSnapshot(JSON.parse(record.payload).data, publicKey));
  assert.ok(reconstructed.every(verifyFrozenSnapshot));
  assert.deepEqual(reconstructed.map(item => item.value), [{ event: 0, value: 10 }, { event: 1, value: 20 }]);
  assert.equal(await advanceCheckpoint(snapshotHistory, snapshotChain, publicKey, snapshotHead, snapshotLocal), false);
  assert.equal(await verifyAnchoredCheckpoint([snapshotFirst], snapshotChain, publicKey, snapshotLocal, snapshotAnchor), false);
} finally {
  snapshotLocal.close();
  snapshotBackend.close();
}
const snapshotReopened = new SqliteCheckpointStore('snapshot-local.db');
const anchorReopened = new SqliteCheckpointStore('snapshot-anchor.db');
try {
  assert.deepEqual(await snapshotReopened.read(snapshotChain), { length: 2, head: snapshotHead });
  assert.equal(await verifyAnchoredCheckpoint(snapshotHistory, snapshotChain, publicKey, snapshotReopened, new AuditAnchorStore(anchorReopened)), true);
} finally {
  snapshotReopened.close();
  anchorReopened.close();
}
const durableChain = 'durable-history-smoke';
const durableFirst = appendAudit(durableChain, 0, null, signSnapshot({ value: 10 }, privateKey), privateKey);
const durableSecond = appendAudit(durableChain, 1, durableFirst, signSnapshot({ value: 20 }, privateKey), privateKey);
const durableTrust = { chainId: durableChain, expectedHead: digest(durableFirst), publicKey };
const durableHead = digest(durableSecond);
const durable = new SqliteAuditHistory('history.db');
try {
  assert.equal(durable.initialize(durableFirst, durableTrust), true);
  assert.equal(durable.initialize(durableFirst, durableTrust), false);
  assert.equal(durable.append(durableChain, durableSecond, publicKey, digest(durableFirst)), true);
  assert.deepEqual(durable.readCheckpoint(durableChain), { length: 2, head: durableHead });
  assert.equal(durable.append(durableChain, durableSecond, publicKey, digest(durableFirst)), false);
} finally {
  durable.close();
}
const durableReopened = new SqliteAuditHistory('history.db');
try {
  const records = durableReopened.restore(durableChain, publicKey, durableHead);
  assert.deepEqual(records, [durableFirst, durableSecond]);
  assert.equal(Object.isFrozen(records), true);
  const snapshots = records.map(record => restoreSignedSnapshot(JSON.parse(record.payload).data, publicKey));
  assert.ok(snapshots.every(verifyFrozenSnapshot));
  assert.deepEqual(snapshots.map(item => item.value), [{ value: 10 }, { value: 20 }]);
  assert.equal(durableReopened.restore(durableChain, publicKey, digest(durableFirst)), null);
} finally {
  durableReopened.close();
}
assert.equal(AUDIT_RUNTIME_VERSION, '1.0.0');
assert.equal(validAuditRuntimeLimits(DEFAULT_AUDIT_RUNTIME_LIMITS), true);
assert.equal(Object.isFrozen(DEFAULT_AUDIT_RUNTIME_LIMITS), true);
const runtimeLimits = {...DEFAULT_AUDIT_RUNTIME_LIMITS, maxHistoryRecords: 2};
const runtimeChain = 'authenticated-runtime-smoke';
const runtimeSigner = generateKeyPairSync('ed25519');
const snapshotSigner = generateKeyPairSync('ed25519');
const runtimeSource = {value: 10, status: 'INDETERMINATE', limitations: ['Verification pending']};
const runtimeFirst = appendAudit(runtimeChain, 0, null, signSnapshot(runtimeSource, snapshotSigner.privateKey), runtimeSigner.privateKey);
const runtimeSecond = appendAudit(runtimeChain, 1, runtimeFirst, signSnapshot({value: 20}, snapshotSigner.privateKey), runtimeSigner.privateKey);
const runtimeThird = appendAudit(runtimeChain, 2, runtimeSecond, signSnapshot({value: 30}, snapshotSigner.privateKey), runtimeSigner.privateKey);
const runtimeTrust = {chainId: runtimeChain, lineageKey: runtimeSigner.publicKey, snapshotKey: snapshotSigner.publicKey};
const runtimeHead = digest(runtimeSecond);
assert.equal(checkAuditChainId(runtimeChain, runtimeLimits).status, 'WITHIN_LIMITS');
assert.equal(checkAuditRecordLimits(runtimeFirst, runtimeLimits).status, 'WITHIN_LIMITS');
assert.equal(checkAuditHistoryLimits([runtimeFirst, runtimeSecond], runtimeLimits).status, 'WITHIN_LIMITS');
assert.equal(checkAuditHistoryLimits([runtimeFirst, runtimeSecond, runtimeThird], runtimeLimits).status, 'LIMIT_EXCEEDED');
const runtimeStore = new SqliteAuditHistory('runtime.db', runtimeLimits);
try {
  const writer = new AuditRuntimeWriter(runtimeStore, runtimeLimits);
  const genesis = writer.initialize(runtimeFirst, {...runtimeTrust, expectedGenesisHead: digest(runtimeFirst)});
  assert.equal(genesis.status, 'COMMITTED');
  assert.equal(genesis.sequence, 0);
  assert.equal(genesis.head, digest(runtimeFirst));
  assert.equal(genesis.snapshotDigest, digest(runtimeSource));
  const appended = writer.append(runtimeSecond, {...runtimeTrust, expectedHead: digest(runtimeFirst)});
  assert.equal(appended.status, 'COMMITTED');
  assert.equal(appended.sequence, 1);
  assert.equal(appended.head, runtimeHead);
  assert.equal(writer.append(runtimeThird, {...runtimeTrust, expectedHead: runtimeHead}).status, 'REJECTED');
  assert.equal(runtimeStore.append(runtimeChain, runtimeThird, runtimeSigner.publicKey, runtimeHead), false);
  assert.deepEqual(runtimeStore.readCheckpoint(runtimeChain), {length: 2, head: runtimeHead});
} finally {
  runtimeStore.close();
}
const runtimeReopened = new SqliteAuditHistory('runtime.db', runtimeLimits);
try {
  const runtime = new AuditRuntime(runtimeReopened, runtimeLimits);
  const reconstructed = runtime.reconstruct({...runtimeTrust, expectedHead: runtimeHead});
  assert.equal(reconstructed.status, 'VERIFIED');
  assert.equal(reconstructed.history.length, 2);
  assert.equal(reconstructed.history.head, runtimeHead);
  assert.equal(Object.isFrozen(reconstructed.history), true);
  assert.equal(Object.isFrozen(reconstructed.history.entries), true);
  assert.deepEqual(reconstructed.history.entries[0].snapshot.value, runtimeSource);
  assert.ok(reconstructed.history.entries.every(entry => verifyFrozenSnapshot(entry.snapshot)));
  assert.equal(runtime.reconstruct({...runtimeTrust, expectedHead: digest(runtimeFirst)}).status, 'UNVERIFIED');
  assert.equal(runtime.reconstruct({...runtimeTrust, snapshotKey: runtimeSigner.publicKey, expectedHead: runtimeHead}).status, 'UNVERIFIED');
  const restrictedRuntime = new AuditRuntime(runtimeReopened, {...runtimeLimits, maxHistoryRecords: 1});
  assert.equal(restrictedRuntime.reconstruct({...runtimeTrust, expectedHead: runtimeHead}).status, 'UNVERIFIED');
} finally {
  runtimeReopened.close();
}
console.log('Installed package authenticated audit runtime verification passed');
console.log('Installed package transactional audit writer verification passed');
console.log('Installed package audit resource enforcement verification passed');
console.log('Installed package durable audit history verification passed');
console.log('Installed package signed snapshot checkpoint verification passed');
console.log('Installed package signed snapshot audit verification passed');
console.log('Installed package immutable snapshot verification passed');
console.log('Installed package audit and anchor verification passed');

const ed = await import('@jamiekinney/tmo-validation/profiles/ed');
const edFS = await import('node:fs');
const edPath = await import('node:path');
const edCrypto = await import('node:crypto');
const edFixtures = edPath.join(process.cwd(), 'fixtures');
const edRead = (n) => JSON.parse(edFS.readFileSync(edPath.join(edFixtures,n),'utf8'));
const edInputs = edRead('synthetic-inputs.json');
const edBundle = edRead('signed-audit-bundle.json');
const edTrust = edRead('retained-trust.json');
const edKeys = {chainId:edTrust.chainId,expectedHead:edTrust.expectedHead,lineageKey:edCrypto.createPublicKey(edTrust.lineagePublic),snapshotKey:edCrypto.createPublicKey(edTrust.snapshotPublic)};
assert.equal(ed.ED_PROFILE_VERSION,'0.1.0-rc.2');
assert.equal(edBundle.records.length,edTrust.length);
assert.equal(ed.verifyProductionReviewHistory(edBundle.records,edInputs,edKeys),true);
assert.equal(ed.verifyProductionReviewHistory(edBundle.records,edInputs,{...edKeys,snapshotKey:edKeys.lineageKey}),false);
assert.equal(ed.evaluateProductionQA(edInputs[0]).authorization,'NOT_AUTHORIZED');
assert.equal(ed.compareProductionRevisions(edInputs[0],edInputs[1]).revisions[0].change,'CONTENT_CHANGED');
console.log('Installed ED profile and independently retained synthetic signed revision replay verified.');
assert.equal(ed.verifyProductionReviewHistory(edBundle.records.slice(0,1),edInputs.slice(0,1),edKeys),false);
assert.equal(ed.verifyProductionReviewHistory(edBundle.records,edInputs,{...edKeys,lineageKey:edCrypto.generateKeyPairSync('ed25519').publicKey}),false);
assert.equal(ed.verifyProductionReviewHistory(edBundle.records,[...edInputs].reverse(),edKeys),false);
const altered=structuredClone(edInputs); altered[0].artifacts[0].base64=Buffer.from('changed').toString('base64');
assert.equal(ed.verifyProductionReviewHistory(edBundle.records,altered,edKeys),false);
console.log('Installed retained ED tamper, wrong key, truncation and revision order rejected.');

// Verify the evidence-bound LE producer through the installed tarball, not a source import.
const leBound = await import('@jamiekinney/tmo-validation/profiles/le');
const lpk=generateKeyPairSync('ed25519'),lhk=generateKeyPairSync('ed25519'),lak=generateKeyPairSync('ed25519');
const lsk=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const lbefore='2026-12-24T10:00:00.000Z',lcutoff='2026-12-24T12:00:00.000Z';
const lreq={schema:'TMO_LE_REVIEW_REQUEST_V1',matterId:'synthetic-matter',propositionId:'prop',purposeId:'review',actorId:'reviewer',role:'reviewer',action:'review',scope:'matter',cutoff:lcutoff,factors:[{id:'fact',valueDigest:digest('present')}],output:'INFORMATION'};
const lpol=signAudit({schema:'TMO_LE_REVIEW_POLICY_V1',matterId:lreq.matterId,propositionId:lreq.propositionId,purposeId:lreq.purposeId,actorId:lreq.actorId,role:lreq.role,action:lreq.action,scopes:[lreq.scope],validFrom:lbefore,validThrough:lcutoff,factors:[{id:'fact',classification:'PERMITTED',relevant:true}]},lpk.privateKey);
const lreview=signAudit({schema:'TMO_LE_HUMAN_REVIEW_V1',matterId:lreq.matterId,cutoff:lcutoff,requestDigest:digest(lreq),available:true,reviewable:true},lhk.privateKey);
const leBytes=Buffer.from(JSON.stringify({factorId:'fact',matterId:lreq.matterId,propositionId:lreq.propositionId,schema:'TMO_LE_OBSERVED_FACT_V1',value:'present'}));
const leArtifact=edCrypto.createHash('sha256').update(leBytes).digest('hex');
const lreceipts=lsk.map((k,i)=>({receipt:signAudit({schema:'TMO_LE_EVIDENCE_RECEIPT_V1',sourceId:'source-'+i,receiptId:'receipt-'+i,matterId:lreq.matterId,propositionId:lreq.propositionId,factorId:'fact',kind:'SUBSTANTIVE',artifactDigest:leArtifact,valueDigest:digest('present'),observedAt:lbefore,capturedAt:lbefore},k.privateKey),observedBytesBase64:leBytes.toString('base64')}));
const lregistry={policyKey:lpk.publicKey,reviewKey:lhk.publicKey,auditKey:lak.publicKey,sources:lsk.map((k,i)=>({sourceId:'source-'+i,originId:'origin-'+i,key:k.publicKey}))};
const lregistryDigest=leBound.computeLEReviewRegistryDigest(lregistry);
const lcase=(evidence)=>{
 const laudit=signAudit({schema:'TMO_LE_REVIEW_AUDIT_V1',matterId:lreq.matterId,cutoff:lcutoff,requestDigest:digest(lreq),policyDigest:digest(lpol),reviewDigest:digest(lreview),registryDigest:lregistryDigest,evidenceDigests:evidence.map(digest).sort()},lak.privateKey);
 return {input:{request:lreq,policy:lpol,evidence,humanReview:lreview,audit:laudit},trust:{...lregistry,expectedPolicyDigest:digest(lpol),expectedReviewDigest:digest(lreview),expectedAuditDigest:digest(laudit),expectedRegistryDigest:lregistryDigest}};
};
const lpositive=lcase(lreceipts), lnegative=lcase(lreceipts.slice(0,1));
const lresult=leBound.qualifyLEReview(lpositive.input,lpositive.trust);
assert.equal(lresult.disposition,'REVIEW');assert.equal(lresult.authorization,'NOT_AUTHORIZED');
assert.equal(lresult.support[0].origins.length,2);
assert.equal(leBound.verifyLEBoundReview(JSON.parse(JSON.stringify(lresult)),lpositive.input,lpositive.trust),true);
assert.equal(leBound.qualifyLEReview(lnegative.input,lnegative.trust).disposition,'HOLD');
assert.equal(leBound.verifyLEBoundReview(lresult,lnegative.input,lnegative.trust),false);
assert.equal(leBound.qualifyLEReview(lpositive.input,{...lpositive.trust,expectedAuditDigest:'0'.repeat(64)}).disposition,'HOLD');
const ltamper=lcase([{...lreceipts[0],observedBytesBase64:Buffer.from('tampered').toString('base64')},lreceipts[1]]);
assert.equal(leBound.qualifyLEReview(ltamper.input,ltamper.trust).disposition,'REJECT');
console.log('Installed LE bound review: positive synthetic policy, independent-source HOLD, replay mismatch, stale audit and observed-byte tamper verified.');
