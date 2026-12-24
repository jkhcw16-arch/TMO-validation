import {it,expect} from "vitest";
import {spawnSync} from "node:child_process";
it("built npm LE subpath resolves in Node ESM and does not discharge missing proof",()=>{
  const child=spawnSync(process.execPath,["--input-type=module","-e",`
   import {LE_PROFILE_ID,dischargeLEProfile,validateGuardProofConsistency} from '@jamiekinney/tmo-validation/profiles/le';
   import assert from 'node:assert/strict';
   assert.equal(LE_PROFILE_ID,'LE');
   const result=dischargeLEProfile({});
   assert.equal(result.status,'INDETERMINATE');
   assert.equal(validateGuardProofConsistency([],result).consistent,false);
  `],{encoding:"utf8"});
  expect(child.status,child.stderr).toBe(0);
});
