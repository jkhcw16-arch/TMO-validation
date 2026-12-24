import fs from "node:fs";
import assert from "node:assert/strict";
import { validateExigentFixture } from "../../../../src/profiles/ca/legacy/src/validator.mjs";

const base=JSON.parse(fs.readFileSync(new URL("../fixtures/exigent-circumstances-v1.fixture.json",import.meta.url)));
const mutants=[
 {id:"MUT-LE101-SOURCE", expectedInvariant:"LE-101", mutate:x=>{x.resources.events[0].sources=[];}},
 {id:"MUT-LE102-ASSERTION", expectedInvariant:"LE-102", mutate:x=>{x.assertedUrgencyAsEstablished=true;}},
 {id:"MUT-LE103-UNKNOWN", expectedInvariant:"LE-103", mutate:x=>{x.unknownAsPass=true;}},
 {id:"MUT-LE104-INDEPENDENCE", expectedInvariant:"LE-104", mutate:x=>{const s=x.resources.sourceRecords[0];x.resources.sourceRecords.push({...s,id:"duplicate-origin"});x.claimedIndependentEvidenceCount=4;}},
 {id:"MUT-LE105-BOUND", expectedInvariant:"LE-105", mutate:x=>{x.provenanceBound=.2;x.proposedFindingStrength=.8;}},
 {id:"MUT-LE106-TIME", expectedInvariant:"LE-106", mutate:x=>{x.resources.events.find(e=>e.id==="evt-post-entry").time.value="2026-01-01T12:01:00Z";}},
 {id:"MUT-LE107-AUTH", expectedInvariant:"LE-107", mutate:x=>{x.authorizationBasis="GOVERNMENT_ACTOR_STATUS_ONLY";}},
 {id:"MUT-SOURCE-REF", expectedInvariant:"SOURCE_ADDRESSABILITY", mutate:x=>{x.resources.events[1].sources=["does-not-exist"];}}
];
const report=[];
for(const m of mutants){
 const x=structuredClone(base);m.mutate(x);const out=validateExigentFixture(x);
 const killed=out.status==="INVALID";
 report.push({id:m.id,expectedInvariant:m.expectedInvariant,killed,status:out.status,failures:out.failures});
 assert.equal(killed,true,`${m.id} survived: ${JSON.stringify(out)}`);
 console.log(`KILLED ${m.id} -> ${out.failures.join(',')}`);
}
const killed=report.filter(x=>x.killed).length;
const score=killed/report.length;
// Results are reported on stdout; do not modify the source tree.
console.log(`MUTATION SCORE ${(score*100).toFixed(1)}% (${killed}/${report.length})`);
