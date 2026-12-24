import {it,expect} from "vitest";
import {spawnSync} from "node:child_process";
it("built CA subpath uses authoritative Core and holds missing qualifications",()=>{
  const child=spawnSync(process.execPath,["--input-type=module","-e",`
    import assert from 'node:assert/strict';
    import {CA_PROFILE_VERSION,caProfile,attachCoreDigest,CoreOutputStatus,asCoreEvaluationId,asCoreAuditRef} from '@jamiekinney/tmo-validation/profiles/ca';
    import {LE_PROFILE_ID} from '@jamiekinney/tmo-validation/profiles/le';
    import {AuditRuntime} from '@jamiekinney/tmo-validation';
    assert.equal(CA_PROFILE_VERSION,'0.1.0-rc.3');
    assert.equal(LE_PROFILE_ID,'LE');
    assert.equal(typeof AuditRuntime,'function');
    const core=attachCoreDigest({contract:'TMO_CORE_OUTPUT',contractVersion:'1.0.0',evaluationId:asCoreEvaluationId('synthetic'),auditRef:asCoreAuditRef('audit'),status:CoreOutputStatus.VALID,generatedAt:'2026-12-24T00:00:00.000Z',limitations:[],assertions:[]});
    assert.equal(caProfile.validate({core,domain:{resources:[],bindings:[]}}).status,'INDETERMINATE');
  `],{encoding:"utf8"});
  expect(child.status,child.stderr).toBe(0);
});
