import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateDerivedOptimization,replayDerivedOptimization,SqliteOptimizationHistory} from '../../dist-lib/index.js';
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
const dir=mkdtempSync(join(tmpdir(),'tmo-opt-')),path=join(dir,'history.db');
const trust={chainId:logId,scope,at:10,logKey:pairs.log.publicKey,keys};
let a,b,raw;
try{
 a=new SqliteOptimizationHistory(path);b=new SqliteOptimizationHistory(path);
 const h1=digest(log[0]),h2=digest(log[1]),h3=digest(log[2]);
 assert.equal(a.append(trust,null,log[0],s1).status,'PERSISTED');
 assert.equal(b.append(trust,null,log[0],s1).status,'REJECTED');
 assert.equal(b.append(trust,h1,log[1],s2).status,'PERSISTED');
 assert.equal(a.append(trust,h1,log[1],s2).status,'REJECTED');
 assert.equal(a.append(trust,h2,log[2],s1).status,'REJECTED');
 assert.equal(a.restore(trust,h2).status,'VERIFIED');
 assert.equal(a.append(trust,h2,log[2],s3).status,'PERSISTED');
 a.close();a=undefined;b.close();b=undefined;
 a=new SqliteOptimizationHistory(path);
 const z=a.restore(trust,h3);assert.equal(z.status,'VERIFIED');
 assert.deepEqual(z.history.map(h=>h.result),results);
 assert.equal(a.restore(trust,h2).status,'INDETERMINATE');
 assert.equal(a.restore({...trust,scope:'other'},h3).status,'INDETERMINATE');
 raw=new DatabaseSync(path);
 raw.prepare("UPDATE optimization_history SET snapshot='{}' WHERE sequence=1").run();
 assert.equal(a.restore(trust,h3).status,'INDETERMINATE');
 raw.prepare("DELETE FROM optimization_history WHERE sequence=2").run();
 assert.equal(a.restore(trust,h3).status,'INDETERMINATE');
 console.log(JSON.stringify({benchmark:'optimization-store',cases:12,passed:true}));
}finally{raw?.close();a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
