import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateDerivedOptimization,replayDerivedOptimization} from '../../dist-lib/index.js';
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

const log=generateKeyPairSync('ed25519'),chainId='optimization-log';
const f=inputs(),snapshot={records:f.records,context:f.ctx,policy:f.policy,supply:f.supply,evidence:f.evidence};
const result=run(f);assert.equal(result.status,'OPTIMAL');
function entry(extra={},key=log.privateKey){return appendAudit(chainId,0,null,{kind:'derived-optimization-v1',scope:'m',at:10,snapshotDigest:digest(snapshot),resultDigest:digest(result),...extra},key);}
const record=entry(),head=digest(record);
const replay=(records=[record],snapshots=[snapshot],h=head,at=10,k=log.publicKey)=>replayDerivedOptimization(records,chainId,h,'m',at,k,keys,snapshots);
const z=replay();assert.equal(z.status,'VERIFIED');assert.deepEqual(z.history[0].result,result);assert.equal(z.dischargeAuthorized,false);
for(const [name,v] of [['wrong head',replay([record],[snapshot],'0'.repeat(64))],['missing snapshot',replay([record],[])],['truncated',replay([],[])],['future',replay([record],[snapshot],head,9)],['shared key',replay([record],[snapshot],head,10,keys.audit)],['substituted snapshot',replay([record],[{...snapshot,supply:inputs({},100).supply}])]]){
 assert.equal(v.status,'INDETERMINATE',name);
}
for(const [name,extra] of [['wrong result',{resultDigest:'bad'}],['wrong snapshot',{snapshotDigest:'bad'}],['wrong scope',{scope:'other'}],['wrong time',{at:9}],['wrong kind',{kind:'other'}]]){
 const e=entry(extra);assert.equal(replay([e],[snapshot],digest(e)).status,'INDETERMINATE',name);
}
const duplicate=appendAudit(chainId,1,record,{kind:'derived-optimization-v1',scope:'m',at:10,snapshotDigest:digest(snapshot),resultDigest:digest(result)},log.privateKey);
assert.equal(replay([record,duplicate],[snapshot,snapshot],digest(duplicate)).status,'INDETERMINATE');
console.log(JSON.stringify({benchmark:'derived-optimization-replay',cases:13,passed:true}));
