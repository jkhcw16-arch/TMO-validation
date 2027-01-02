import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateDerivedOptimization} from '../../dist-lib/index.js';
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

const ap=generateKeyPairSync('ed25519'),sp=generateKeyPairSync('ed25519');
const keys={audit:a.publicKey,authority:h.publicKey,delivery:v.publicKey,riskPolicy:p.publicKey,risk:r.publicKey,capacity:c.publicKey,allocationPolicy:ap.publicKey,supply:sp.publicKey};
function inputs(opts={},budget=120,available=70){
 const f=fixture(opts),ctx={scope:'m',chainId:chain,head:f.head,at:10},contextDigest=digest(ctx);
 const policy=signAudit({kind:'allocation-policy-v1',contextDigest,issuedAt:1,budget,domains:[{prime:2,unit:'hours',minimum:0,weight:5}]},ap.privateKey);
 const supply=signAudit({kind:'allocation-supply-v1',contextDigest,policyDigest:digest(policy),issuedAt:2,domains:[{prime:2,unit:'hours',cost:2,availableLower:available}]},sp.privateKey);
 return {records:f.records,ctx,policy,supply,evidence:[{prime:2,unit:'hours',policy:f.policy,risk:f.risk,before:f.first,after:f.last}]};
}
const run=(f,k=keys)=>evaluateDerivedOptimization(f.records,f.ctx,f.policy,f.supply,f.evidence,k);
for(const [name,opts,budget,available,lo,hi,burden,residual] of [
 ['early',{},120,70,40,40,760,60],
 ['late',{when:8},120,70,40,40,920,60],
 ['uncertain',{after:B(50,70)},80,70,30,50,760,60],
 ['restored',{after:B(100)},120,70,0,0,760,60],
 ['erosion',{after:B(10)},120,70,90,90,760,60],
 ['no delivery',{delivery:0},120,20,40,40,1000,100]]){
 const z=run(inputs(opts,budget,available));assert.equal(z.status,'OPTIMAL',name);
 assert.deepEqual(z.provenance[0].requirement,{lower:lo,upper:hi});
 const oracle=Array.from({length:hi+1},(_,i)=>i).filter(i=>i<=available&&i*2<=budget).at(-1);
 assert.equal(z.allocation[0].allocated,oracle);assert.equal(z.weightedUnmet,(hi-oracle)*5);
 assert.equal(z.allocation[0].historicalBurden,burden);assert.equal(z.allocation[0].historicalObligation,residual);
 assert.equal(z.dischargeAuthorized,false);assert.equal(z.authorization,'NOT_ESTABLISHED');
 console.log(JSON.stringify({benchmark:'derived-optimization',name,lo,hi,allocated:oracle,burden,residual,passed:true}));
}
const f=inputs();
for(const [name,z] of [['wrong head',run({...f,ctx:{...f.ctx,head:'0'.repeat(64)}})],['truncated',run({...f,records:f.records.slice(0,1)})],['shared key',run(f,{...keys,supply:keys.capacity})],['rogue capacity',run(inputs({signer:x.privateKey}))],['wrong state',run(inputs({extra:{governanceDigest:'bad'}}))],['wrong prior',run(inputs({extra:{previousCapacityDigest:'bad'}}))],['future',run(inputs({extra:{issuedAt:11}}))],['negative capacity',run(inputs({after:B(-1)}))],['missing domain',run({...f,evidence:[]})],['wrong unit',run({...f,evidence:[{...f.evidence[0],unit:'visits'}]})],['supply substitution',run({...f,supply:inputs({},100).supply})],['wrong scope',run({...f,ctx:{...f.ctx,scope:'other'}})]]){
 assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'derived-optimization',name,passed:true}));
}
console.log(JSON.stringify({benchmark:'derived-optimization-summary',cases:18,passed:true}));
