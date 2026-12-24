import assert from 'node:assert/strict';
import * as root from '@jamiekinney/tmo-validation';
import * as core from '@jamiekinney/tmo-validation/core';
import * as contract from '@jamiekinney/tmo-validation/core/contract';
import * as ca from '@jamiekinney/tmo-validation/profiles/ca';
import * as ed from '@jamiekinney/tmo-validation/profiles/ed';
assert.equal(core.CORE_OUTPUT_CONTRACT,'TMO_CORE_OUTPUT');
assert.equal(core.CORE_OUTPUT_VERSION,'1.0.0');
assert.equal(core.CORE_DIGEST_SCHEMA,'TMO_CORE_DIGEST_V1');
assert.equal(core.CORE_DIGEST_ALGORITHM,'SHA-256');
assert.deepEqual(Object.keys(core).sort(),Object.keys(contract).sort());
for(const k of Object.keys(core)){
 assert.strictEqual(contract[k],core[k],k+' alias identity');
 assert.strictEqual(root[k],core[k],k+' root identity');
 assert.strictEqual(ca[k],core[k],k+' CA identity');
 assert.strictEqual(ed[k],core[k],k+' ED identity');
}
const payload={contract:core.CORE_OUTPUT_CONTRACT,contractVersion:core.CORE_OUTPUT_VERSION,evaluationId:core.asCoreEvaluationId('core-interface'),status:core.CoreOutputStatus.VALID,
 assertions:[{id:'fact',kind:'OBSERVATION',statement:'Synthetic contract fixture',evidence:[core.asCoreEvidenceRef('source')],confidence:{status:'ESTABLISHED',basis:'DERIVED'}}],
 auditRef:core.asCoreAuditRef('audit'),limitations:[],generatedAt:'2026-12-24T00:00:00.000Z'};
const expected='a8024da1a7f1e1b53cdb8010753717e0e3c82e951740f0e7a29caf382489b6e0';
const envelope=core.attachCoreDigest(payload);
assert.equal(envelope.digest,expected);assert.equal(ca.computeCoreDigest(payload),expected);assert.equal(ed.computeCoreDigest(payload),expected);
assert.deepEqual(core.validateCoreBoundary(envelope).status,'VALID');
assert.equal(root.verifyCoreDigest(JSON.parse(JSON.stringify(envelope))),true);
assert.equal(contract.validateCoreBoundary({...envelope,generatedAt:'2026-12-25T00:00:00.000Z'}).status,'INVALID');
assert.equal(core.verifyCoreDigest({...envelope,limitations:['tampered']}),false);
const unknown=core.attachCoreDigest({...payload,status:core.CoreOutputStatus.INDETERMINATE});
assert.equal(core.validateCoreBoundary(unknown).status,'INDETERMINATE');
assert.equal(core.validateCoreBoundary(core.attachCoreDigest({...payload,status:core.CoreOutputStatus.INVALID})).status,'INVALID');
await assert.rejects(import('@jamiekinney/tmo-validation/dist-lib/core/contract/index.js'),{code:'ERR_PACKAGE_PATH_NOT_EXPORTED'});
console.log('Core 1.0.0 direct package interface: '+Object.keys(core).length+' runtime symbols share exact root, alias, CA and ED identities; golden digest, status and tamper contracts passed.');
