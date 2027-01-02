import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateCapacityRestoration} from '../../dist-lib/index.js';
const [a,h,v,p,r,c,x]=Array.from({length:7},()=>generateKeyPairSync('ed25519'));
const context={scope:'m',prime:2,at:10,unit:'hours'},chain='capacity',B=(lower,upper=lower)=>({lower,upper});
function fixture({delivery=40,when=4,after=B(60),before=B(20),extra={},signer=c.privateKey}={}){
 const records=[];
 function add(kind,quantity,at,key){const attestation=signAudit({kind,quantity,at,scope:'m',chainId:chain,prime:2,unit:'hours',responsible:'agency',...(kind==='delivery'?{deliveryId:'d'}:{})},key.privateKey);records.push(appendAudit(chain,records.length,records.at(-1)??null,{kind,at,attestation},a.privateKey));}
 add('requirement',100,0,h);if(delivery)add('delivery',delivery,when,v);
 const head=digest(records.at(-1)),g=replayDynamicGovernance(records,chain,head,'m',10,a.publicKey,h.publicKey,v.publicKey);
 const cd=digest(context),policy=signAudit({kind:'risk-resource-policy-v1',contextDigest:cd,issuedAt:0,coefficient:B(1)},p.privateKey);
 const common={contextDigest:cd,policyDigest:digest(policy)};
 const risk=signAudit({kind:'risk-observation-v1',...common,issuedAt:1,level:B(80),growth:B(20)},r.privateKey);
 const first=signAudit({kind:'capacity-observation-v1',...common,issuedAt:1,capacity:before},c.privateKey);
 const last=signAudit({kind:'capacity-observation-v1',...common,issuedAt:10,capacity:after,governanceDigest:digest(g),previousCapacityDigest:digest(first),...extra},signer);
 return {records,head,policy,risk,first,last};
}
function run(f,ctx=context,ck=c.publicKey){return evaluateCapacityRestoration(f.records,chain,f.head,ctx,a.publicKey,h.publicKey,v.publicKey,p.publicKey,r.publicKey,ck,f.policy,f.risk,f.first,f.last);}
for(const [name,opts,burden,residual,lo,hi,cl,ch] of [
 ['none',{delivery:0,after:B(20)},1000,100,80,80,0,0],
 ['early',{},760,60,40,40,40,40],
 ['late',{when:8},920,60,40,40,40,40],
 ['restored',{delivery:100,after:B(100)},400,0,0,0,80,80],
 ['erosion',{after:B(10)},760,60,90,90,-10,-10],
 ['uncertain',{before:B(15,25),after:B(50,70)},760,60,30,50,25,55],
 ['no delivery improvement',{delivery:0},1000,100,40,40,40,40]]){
 const z=run(fixture(opts));assert.equal(z.status,'REASSESSED',name);assert.deepEqual(z.prospectiveRequirement,{lower:lo,upper:hi});assert.deepEqual(z.capacityChange,{lower:cl,upper:ch});assert.equal(z.historicalBurden,burden);assert.equal(z.outstandingHistoricalObligation,residual);assert.equal(z.dischargeAuthorized,false);assert.equal(z.causalAttribution,'UNESTABLISHED');console.log(JSON.stringify({benchmark:'capacity',name,burden,residual,lo,hi,cl,ch,passed:true}));
}
const f=fixture();
for(const [name,z] of [['wrong head',run({...f,head:'0'.repeat(64)})],['truncated',run({...f,records:f.records.slice(0,1)})],['wrong scope',run(f,{...context,scope:'other'})],['wrong unit',run(f,{...context,unit:'visits'})],['shared key',run(f,context,r.publicKey)],['rogue',run(fixture({signer:x.privateKey}))],['stale',run(fixture({extra:{issuedAt:1}}))],['future',run(fixture({extra:{issuedAt:11}}))],['wrong state',run(fixture({extra:{governanceDigest:'bad'}}))],['wrong prior',run(fixture({extra:{previousCapacityDigest:'bad'}}))],['negative capacity',run(fixture({after:B(-1)}))]]){
 assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'capacity',name,passed:true}));
}
