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

import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import {canonicalize} from '../../dist-lib/index.js';
const dir=mkdtempSync(join(tmpdir(),'tmo-perf-'));
const trust={chainId:logId,scope,at:100,logKey:pairs.log.publicKey,keys};
const log=[],snapshots=[],results=[];
for(let i=0;i<32;i++){
 const s=snapshot(i+1,i%11,15),z=evaluateDerivedOptimization(s.records,s.context,s.policy,s.supply,s.evidence,keys);
 assert.equal(z.status,'OPTIMAL');snapshots.push(s);results.push(z);
 log.push(appendAudit(logId,i,log.at(-1)??null,{kind:'derived-optimization-v1',scope,at:s.context.at,snapshotDigest:digest(s),resultDigest:digest(z)},pairs.log.privateKey));
}
const ap=join(dir,'auth.db'),bp=join(dir,'raw.db');
let a,b;
try{
 a=new SqliteOptimizationHistory(ap);b=new DatabaseSync(bp);
 b.exec('PRAGMA synchronous=FULL; CREATE TABLE optimization_history(chain_id TEXT NOT NULL, sequence INTEGER NOT NULL, record TEXT NOT NULL, snapshot TEXT NOT NULL, PRIMARY KEY(chain_id,sequence))');
 let authAppend=0,rawAppend=0;
 for(let i=0;i<log.length;i++){
  let t=performance.now();assert.equal(a.append(trust,i?digest(log[i-1]):null,log[i],snapshots[i]).status,'PERSISTED');authAppend+=performance.now()-t;
  t=performance.now();b.exec('BEGIN IMMEDIATE');b.prepare('INSERT INTO optimization_history VALUES(?,?,?,?)').run(logId,i,canonicalize(log[i]),canonicalize(snapshots[i]));b.exec('COMMIT');rawAppend+=performance.now()-t;
  if([1,4,8,16,32].includes(i+1)){
   const auth=[],raw=[];
   for(let k=0;k<3;k++){
    t=performance.now();const z=a.restore(trust,digest(log[i]));auth.push(performance.now()-t);assert.equal(z.status,'VERIFIED');assert.deepEqual(z.history.map(h=>h.result),results.slice(0,i+1));
    t=performance.now();const rows=b.prepare('SELECT record,snapshot FROM optimization_history ORDER BY sequence').all().map(r=>[JSON.parse(r.record),JSON.parse(r.snapshot)]);raw.push(performance.now()-t);assert.equal(rows.length,i+1);
   }
   console.log(JSON.stringify({benchmark:'optimization-performance',length:i+1,authAppendMs:authAppend,rawAppendMs:rawAppend,authReplayMs:auth.sort((x,y)=>x-y)[1],rawReadMs:raw.sort((x,y)=>x-y)[1],authBytes:statSync(ap).size,rawBytes:statSync(bp).size,rssBytes:process.memoryUsage().rss,processPeakRssKiB:process.resourceUsage().maxRSS}));
  }
 }
 const head=digest(log.at(-1));
 assert.equal(a.append(trust,head,log.at(-1),{...snapshots.at(-1),padding:'x'.repeat(8388608)}).status,'REJECTED');
 assert.equal(a.restore(trust,head).status,'VERIFIED');
 a.close();a=undefined;
 const corrupt=new DatabaseSync(ap);
 try{
  corrupt.prepare("UPDATE optimization_history SET snapshot=? WHERE sequence=0").run('x'.repeat(8388609));
 }finally{corrupt.close();}
 a=new SqliteOptimizationHistory(ap);assert.equal(a.restore(trust,head).status,'INDETERMINATE');a.close();a=undefined;
 for(const mode of ['aggregate','count']){
  const p=join(dir,mode+'.db');const init=new SqliteOptimizationHistory(p);init.close();
  const d=new DatabaseSync(p);
  try{
   d.exec('BEGIN');const insert=d.prepare('INSERT INTO optimization_history VALUES(?,?,?,?)');
   const payload=mode==='aggregate'?JSON.stringify('x'.repeat(7*1024*1024)):'{}';
   for(let i=0;i<(mode==='aggregate'?10:1001);i++)insert.run(logId,i,'{}',payload);
   d.exec('COMMIT');
  }finally{d.close();}
  const store=new SqliteOptimizationHistory(p);try{assert.equal(store.restore(trust,head).status,'INDETERMINATE');}finally{store.close();}
 }
 console.log(JSON.stringify({benchmark:'optimization-storage-bounds',oversizeAppend:true,oversizeRead:true,aggregateRead:true,countRead:true,validHistoryPreserved:true,passed:true}));
}finally{a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
