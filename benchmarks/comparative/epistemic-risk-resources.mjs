import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,evaluateRiskResources} from '../../dist-lib/index.js';
const [p,r,c,x]=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
const context={scope:'m',prime:3,at:10,unit:'hours'},cd=digest(context);
const B=(lower,upper=lower)=>({lower,upper});
function fixture({coefficient=B(1),level=B(60),growth=B(20),capacity=B(30),policyExtra={},riskExtra={},capacityExtra={},riskSigner=r.privateKey}={}){
 const policy=signAudit({kind:'risk-resource-policy-v1',contextDigest:cd,issuedAt:1,coefficient,...policyExtra},p.privateKey);
 const common={contextDigest:cd,policyDigest:digest(policy),issuedAt:2};
 return [policy,signAudit({kind:'risk-observation-v1',...common,level,growth,...riskExtra},riskSigner),signAudit({kind:'capacity-observation-v1',...common,capacity,...capacityExtra},c.privateKey)];
}
const run=(f=fixture(),ctx=context,ck=c.publicKey)=>evaluateRiskResources(ctx,...f,p.publicKey,r.publicKey,ck);
for(const [name,options,lower,upper] of [
 ['unassisted',{capacity:B(10)},70,70],['assisted',{capacity:B(40)},40,40],['restored',{capacity:B(80)},0,0],['growth',{growth:B(50),capacity:B(40)},70,70],['deprivation',{growth:B(50),capacity:B(10)},100,100],['uncertain',{level:B(50,70),growth:B(10,30),capacity:B(20,40),coefficient:B(.5,1.5)},0,130],['rounding',{coefficient:B(.51),capacity:B(0)},41,41]]){
 const z=run(fixture(options));assert.equal(z.status,'BOUNDED');assert.deepEqual(z.requirement,{lower,upper});console.log(JSON.stringify({benchmark:'risk-resources',name,lower,upper,passed:true}));
}
for(const [name,z] of [['negative',run(fixture({level:B(-1,2)}))],['reversed',run(fixture({capacity:B(40,20)}))],['future',run(fixture({riskExtra:{issuedAt:11}}))],['prepolicy',run(fixture({capacityExtra:{issuedAt:0}}))],['wrong policy',run(fixture({riskExtra:{policyDigest:'bad'}}))],['wrong context',run(fixture(),{...context,scope:'other'})],['wrong prime',run(fixture(),{...context,prime:5})],['wrong unit',run(fixture(),{...context,unit:'visits'})],['rogue',run(fixture({riskSigner:x.privateKey}))],['shared key',run(fixture(),context,r.publicKey)],['overflow',run(fixture({coefficient:B(Number.MAX_VALUE)}))],['missing bounds',run(fixture({riskExtra:{growth:null}}))]]){
 assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'risk-resources',name,passed:true}));
}
