import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import fc from "fast-check";
import { validateExigentFixture } from "../../../../src/profiles/ca/legacy/src/validator.mjs";

const base=JSON.parse(fs.readFileSync(new URL("../fixtures/exigent-circumstances-v1.fixture.json",import.meta.url)));
const clone=()=>structuredClone(base);
const opts={numRuns:500,seed:20261112};

test("LE-106 post-entry evidence can never move to/before entry without INVALID",()=>{
 fc.assert(fc.property(fc.integer({min:-86400000,max:86400000}),delta=>{
   const x=clone(); const entry=Date.parse(x.resources.events.find(e=>e.id==="evt-entry").time.value);
   x.resources.events.find(e=>e.id==="evt-post-entry").time.value=new Date(entry+delta).toISOString();
   const out=validateExigentFixture(x);
   return delta>0 ? out.status==="INDETERMINATE" : out.status==="INVALID";
 }),opts);
});

test("LE-105 proposed finding strength above provenance bound is always INVALID",()=>{
 fc.assert(fc.property(fc.double({min:0,max:1,noNaN:true}),fc.double({min:0,max:1,noNaN:true}),(bound,strength)=>{
   fc.pre(strength>bound); const x=clone(); x.provenanceBound=bound; x.proposedFindingStrength=strength;
   return validateExigentFixture(x).status==="INVALID";
 }),opts);
});

test("LE-104 copies sharing an origin never increase independent origin count",()=>{
 fc.assert(fc.property(fc.integer({min:1,max:30}),n=>{
   const x=clone(); const src=x.resources.sourceRecords[0];
   for(let i=0;i<n;i++) x.resources.sourceRecords.push({...src,id:`dup-${i}`});
   const out=validateExigentFixture(x);
   return out.audit.independentOriginCount===3;
 }),opts);
});

test("LE-104 claiming duplicate records as independent is INVALID",()=>{
 fc.assert(fc.property(fc.integer({min:1,max:30}),n=>{
   const x=clone(); const src=x.resources.sourceRecords[0];
   for(let i=0;i<n;i++) x.resources.sourceRecords.push({...src,id:`dup-${i}`});
   x.claimedIndependentEvidenceCount=3+n;
   return validateExigentFixture(x).status==="INVALID";
 }),opts);
});

test("LE-103 unknownAsPass is always INVALID regardless of unrelated input",()=>{
 fc.assert(fc.property(fc.string(),noise=>{
   const x=clone(); x.unknownAsPass=true; x.unrelated=noise;
   return validateExigentFixture(x).failures.includes("LE-103_UNKNOWN_AS_PASS");
 }),opts);
});

test("LE-107 government actor status alone never authorizes entry",()=>{
 fc.assert(fc.property(fc.string(),noise=>{
   const x=clone(); x.authorizationBasis="GOVERNMENT_ACTOR_STATUS_ONLY"; x.unrelated=noise;
   return validateExigentFixture(x).failures.includes("LE-107_AUTHORIZATION_COLLAPSE");
 }),opts);
});

test("LE-101 every synthetic event requires at least one addressable source",()=>{
 fc.assert(fc.property(fc.integer({min:0,max:2}),index=>{
   const x=clone(); x.resources.events[index].sources=[];
   const out=validateExigentFixture(x);
   return out.status==="INVALID" && out.failures.includes("V_SYNTHETIC_SOURCE_REQUIRED");
 }),opts);
});

test("baseline remains INDETERMINATE under irrelevant fields",()=>{
 fc.assert(fc.property(fc.dictionary(fc.string({maxLength:12}),fc.jsonValue()),extra=>{
   const x=clone(); x.nonSemantic=extra;
   return validateExigentFixture(x).status==="INDETERMINATE";
 }),{numRuns:250,seed:20261112});
});
