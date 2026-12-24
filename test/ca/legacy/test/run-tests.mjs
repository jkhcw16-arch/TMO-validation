import fs from "node:fs";
import assert from "node:assert/strict";
import {validateExigentFixture,applyNamedMutation} from "../../../../src/profiles/ca/legacy/src/validator.mjs";
const fixture=JSON.parse(fs.readFileSync(new URL("../fixtures/exigent-circumstances-v1.fixture.json",import.meta.url)));
const mutations=JSON.parse(fs.readFileSync(new URL("../fixtures/exigent-circumstances-mutation-cases.json",import.meta.url)));
const base=validateExigentFixture(fixture);
assert.equal(base.status,"INDETERMINATE");
assert.deepEqual(base.failures,[]);
assert.deepEqual(base.audit.excludedRetroactiveEvidence,["evt-post-entry"]);
let passed=3;
for(const m of mutations){
 const out=validateExigentFixture(applyNamedMutation(fixture,m.id));
 const expected=m.expected==="REJECT"?"INVALID":"INDETERMINATE";
 assert.equal(out.status,expected,`${m.id}: ${JSON.stringify(out)}`);
 console.log(`PASS ${m.id} -> ${out.status}`); passed++;
}
// Schema/source controls
const noSource=structuredClone(fixture); noSource.resources.events[0].sources=[];
assert.equal(validateExigentFixture(noSource).status,"INVALID"); passed++;
const badRef=structuredClone(fixture); badRef.resources.events[0].sources=["missing"];
assert.equal(validateExigentFixture(badRef).status,"INVALID"); passed++;
console.log(`TOTAL ${passed} PASS ${passed} FAIL 0`);
