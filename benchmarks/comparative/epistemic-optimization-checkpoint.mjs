import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateDerivedOptimization,replayDerivedOptimization,SqliteOptimizationHistory,recoverOptimizationCheckpoint} from '../../dist-lib/index.js';
const names=['audit','authority','delivery','riskPolicy','risk','capacity','allocationPolicy','supply','log'];
const pairs=Object.fromEntries(names.map(n=>[n,generateKeyPairSync('ed25519')]));
const keys=Object.fromEntries(names.filter(n=>n!=='log').map(n=>[n,pairs[n].publicKey]));
const sign=(n,p)=>signAudit(p,pairs[n].privateKey),primes=[2,3,7,11,13],scope='multi',chainId='governance',logId='optimization';
const records=[];
function add(kind,prime,quantity,at){
 const attestation=sign(kind==='delivery'?'delivery':'authority',{kind,prime,quantity,at,scope,chainId,unit:'hours',responsible:'agency',...(kind==='delivery'?{deliveryId:'d'+prime}:{})});
 records.push(appendAudit(chainId,records.length,records.at(-1)??null,{kind,at,attestation},pairs.audit.privateKey));
}
for(const p of primes)add('requirement',p,10,0);
function snapshot(at,capacity,budget){
 const history=[...records],head=digest(history.at(-1)),context={scope,chainId,head,at};
 const g=replayDynamicGovernance(history,chainId,head,scope,at,keys.audit,keys.authority,keys.delivery);
 assert.equal(g.status,'VERIFIED');
 const contextDigest=digest(context);
 const policy=sign('allocationPolicy',{kind:'allocation-policy-v1',contextDigest,issuedAt:0,budget,domains:primes.map((prime,i)=>({prime,unit:'hours',minimum:0,weight:i+1}))});
 const supply=sign('supply',{kind:'allocation-supply-v1',contextDigest,policyDigest:digest(policy),issuedAt:at,domains:primes.map(prime=>({prime,unit:'hours',cost:1,availableLower:10}))});
 const evidence=primes.map(prime=>{
 const cd=digest({scope,prime,unit:'hours',at}),B=n=>({lower:n,upper:n});
 const policy=sign('riskPolicy',{kind:'risk-resource-policy-v1',contextDigest:cd,issuedAt:0,coefficient:B(1)});
 const common={contextDigest:cd,policyDigest:digest(policy)};
 const risk=sign('risk',{kind:'risk-observation-v1',...common,issuedAt:0,level:B(8),growth:B(2)});
 const before=sign('capacity',{kind:'capacity-observation-v1',...common,issuedAt:0,capacity:B(0)});
 const after=sign('capacity',{kind:'capacity-observation-v1',...common,issuedAt:at,capacity:B(capacity),governanceDigest:digest(g),previousCapacityDigest:digest(before)});
 return {prime,unit:'hours',policy,risk,before,after};
 });
 return {records:history,context,policy,supply,evidence};
}
const s1=snapshot(2,0,15);
for(const p of primes)add('delivery',p,4,4);
const s2=snapshot(6,4,15),s3=snapshot(10,10,15);
const snapshots=[s1,s2,s3],log=[];
const results=snapshots.map(s=>{
 const z=evaluateDerivedOptimization(s.records,s.context,s.policy,s.supply,s.evidence,keys);
 assert.equal(z.status,'OPTIMAL');
 log.push(appendAudit(logId,log.length,log.at(-1)??null,{kind:'derived-optimization-v1',scope,at:s.context.at,snapshotDigest:digest(s),resultDigest:digest(z)},pairs.log.privateKey));
 return z;
});

import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
const dir=mkdtempSync(join(tmpdir(),'tmo-checkpoint-')),path=join(dir,'history.db');
const cp=generateKeyPairSync('ed25519'),rogue=generateKeyPairSync('ed25519');
const trust={chainId:logId,scope,at:10,logKey:pairs.log.publicKey,keys};
const head=digest(log[2]),payload={kind:'optimization-checkpoint-v1',chainId:logId,scope,head,sequence:3,at:10};
const signed=p=>signAudit(p,cp.privateKey),valid=signed(payload);
let db=new SqliteOptimizationHistory(path);
try{
 for(let i=0;i<3;i++)assert.equal(db.append(trust,i?digest(log[i-1]):null,log[i],snapshots[i]).status,'PERSISTED');
 db.close();db=new SqliteOptimizationHistory(path);
 const recover=(c=valid,k=cp.publicKey,t=trust,min=3,h=head)=>recoverOptimizationCheckpoint(db,t,c,k,min,h);
 const z=recover();assert.equal(z.status,'VERIFIED');assert.deepEqual(z.history.map(x=>x.result),results);assert.equal(z.dischargeAuthorized,false);
 const invalid=[
 ()=>recover(signed({...payload,scope:'other'})),
 ()=>recover(signed({...payload,chainId:'other'})),
 ()=>recover(signed({...payload,at:11})),
 ()=>recover(signed({...payload,at:9})),
 ()=>recover(signed({...payload,sequence:4})),
 ()=>recover(signed({...payload,sequence:2})),
 ()=>recover(signed({...payload,head:digest(log[1])})),
 ()=>recover(signAudit(payload,rogue.privateKey)),
 ()=>recover(signAudit(payload,pairs.log.privateKey),pairs.log.publicKey),
 ()=>recover(valid,cp.publicKey,trust,4),
 ()=>recover(valid,cp.publicKey,trust,3,digest(log[1])),
 ()=>recover(valid,cp.publicKey,{...trust,scope:'other'}),
 ()=>recover({...valid,signature:'invalid'})
 ];
 for(const test of invalid)assert.equal(test().status,'INDETERMINATE');
 db.close();const raw=new DatabaseSync(path);raw.prepare('DELETE FROM optimization_history WHERE sequence=2').run();raw.close();db=new SqliteOptimizationHistory(path);
 assert.equal(recover().status,'INDETERMINATE');
 const old=signed({...payload,head:digest(log[1]),sequence:2,at:6});
 assert.equal(recover(old,cp.publicKey,trust,3,head).status,'INDETERMINATE');
 assert.equal(recover(old,cp.publicKey,trust,2,digest(log[1])).status,'VERIFIED');
 console.log(JSON.stringify({benchmark:'optimization-checkpoint',cases:17,rollbackRejected:true,staleAnchorLimitationDemonstrated:true,passed:true}));
}finally{db.close();rmSync(dir,{recursive:true,force:true});}
