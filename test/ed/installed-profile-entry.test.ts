import {it,expect} from "vitest";
import {spawnSync} from "node:child_process";
it("built ED subpath resolves in Node ESM with authoritative Core and production review",()=>{
  const child=spawnSync(process.execPath,["--input-type=module","-e",`
    import assert from 'node:assert/strict';
    import {ED_PROFILE_VERSION,edProfile,attachCoreDigest,CoreOutputStatus,asCoreEvaluationId,asCoreAuditRef,evaluateProductionQA,verifyProductionReviewHistory} from '@jamiekinney/tmo-validation/profiles/ed';
    import {AuditRuntime} from '@jamiekinney/tmo-validation';
    import {LE_PROFILE_ID} from '@jamiekinney/tmo-validation/profiles/le';
    assert.equal(ED_PROFILE_VERSION,'0.1.0-rc.2');
    assert.equal(LE_PROFILE_ID,'LE');
    assert.equal(typeof AuditRuntime,'function');
    assert.equal(typeof evaluateProductionQA,'function');
    assert.equal(typeof verifyProductionReviewHistory,'function');
    const core=attachCoreDigest({contract:'TMO_CORE_OUTPUT',contractVersion:'1.0.0',evaluationId:asCoreEvaluationId('synthetic'),auditRef:asCoreAuditRef('audit'),status:CoreOutputStatus.VALID,generatedAt:'2026-12-24T00:00:00.000Z',limitations:[],assertions:[]});
    const r=edProfile.validate({core,domain:{matter:{matterId:'synthetic',dataSourceIds:[],collectedItemIds:[],representationIds:[],activeHoldResourceIds:[],stages:[],edToLeInputs:[]},bindings:[]}});
    assert.notEqual(r.status,'VALID');
  `],{encoding:"utf8"});
  expect(child.status,child.stderr).toBe(0);
});
