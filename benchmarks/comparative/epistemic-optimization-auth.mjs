import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateAuthenticatedOptimization,optimizeProtectiveResources} from '../../dist-lib/index.js';
const names=['audit','authority','delivery','policy','supply','requirements'];
const pairs=Object.fromEntries(names.map(n=>[n,generateKeyPairSync('ed25519')]));
const keys=Object.fromEntries(names.map(n=>[n,pairs[n].publicKey]));
const rogue=generateKeyPairSync('ed25519');
function fixture({budget=120,available=70,minimum=40,lower=60,upper=90,policyExtra={},supplyExtra={},reqExtra={},signer=pairs.requirements.privateKey}={}){
 const records=[],chainId='opt',scope='m',at=10;
 for(const [kind,quantity,t] of [['requirement',100,0],['delivery',40,4]]){
 const attestation=signAudit({kind,quantity,at:t,scope,chainId,prime:2,unit:'hours',responsible:'agency',...(kind==='delivery'?{deliveryId:'d'}:{})},pairs[kind==='delivery'?'delivery':'authority'].privateKey);
 records.push(appendAudit(chainId,records.length,records.at(-1)??null,{kind,at:t,attestation},pairs.audit.privateKey));
 }
 const head=digest(records.at(-1)),context={scope,chainId,head,at},g=replayDynamicGovernance(records,chainId,head,scope,at,keys.audit,keys.authority,keys.delivery);
 const contextDigest=digest(context),d={prime:2,unit:'hours'};
 const policy=signAudit({kind:'allocation-policy-v1',contextDigest,issuedAt:1,budget,domains:[{...d,minimum,weight:5}],...policyExtra},pairs.policy.privateKey);
 const common={contextDigest,policyDigest:digest(policy),issuedAt:2};
 const supply=signAudit({kind:'allocation-supply-v1',...common,domains:[{...d,cost:2,availableLower:available}],...supplyExtra},pairs.supply.privateKey);
 const requirements=signAudit({kind:'allocation-requirements-v1',...common,governanceDigest:digest(g),domains:[{...d,requiredLower:lower,requiredUpper:upper}],...reqExtra},signer);
 return {records,context,policy,supply,requirements};
}
const run=(f,k=keys)=>evaluateAuthenticatedOptimization(f.records,f.context,f.policy,f.supply,f.requirements,k);
for(const [name,opts,allocated] of [['bounded',{},60],['supply limited',{available:45},45],['fully funded',{budget:200,available:100},90],['zero need',{lower:0,upper:0,minimum:0},0]]){
 const z=run(fixture(opts));assert.equal(z.status,'OPTIMAL');assert.equal(z.allocation[0].allocated,allocated);assert.equal(z.allocation[0].historicalBurden,760);assert.equal(z.allocation[0].historicalObligation,60);assert.equal(z.dischargeAuthorized,false);assert.equal(z.authorization,'NOT_ESTABLISHED');assert.equal(z.weightedUnmet,optimizeProtectiveResources(z.allocation,z.budget).weightedUnmet);console.log(JSON.stringify({benchmark:'authenticated-optimization',name,allocated,weightedUnmet:z.weightedUnmet,passed:true}));
}
for(const opts of [{budget:10},{available:10}])assert.equal(run(fixture(opts)).status,'INFEASIBLE');
const f=fixture();
for(const [name,z] of [['rogue',run(fixture({signer:rogue.privateKey}))],['shared key',run(f,{...keys,supply:keys.policy})],['wrong scope',run({...f,context:{...f.context,scope:'other'}})],['wrong head',run({...f,context:{...f.context,head:'0'.repeat(64)}})],['truncated',run({...f,records:f.records.slice(0,1)})],['wrong policy',run(fixture({supplyExtra:{policyDigest:'bad'}}))],['wrong state',run(fixture({reqExtra:{governanceDigest:'bad'}}))],['future',run(fixture({reqExtra:{issuedAt:11}}))],['prepolicy',run(fixture({reqExtra:{issuedAt:0}}))],['reversed bounds',run(fixture({lower:100}))],['wrong unit',run(fixture({reqExtra:{domains:[{prime:2,unit:'visits',requiredLower:60,requiredUpper:90}]}}))],['missing domain',run(fixture({reqExtra:{domains:[]}}))],['negative supply',run(fixture({available:-1}))]]){
 assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'authenticated-optimization',name,passed:true}));
}
console.log(JSON.stringify({benchmark:'authenticated-optimization-summary',cases:19,passed:true}));
