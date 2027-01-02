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

import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {performance} from 'node:perf_hooks';
const dir=mkdtempSync(join(tmpdir(),'tmo-stress-')),path=join(dir,'history.db'),input=join(dir,'input.json');
const trust={chainId:logId,scope,at:10,logKey:pairs.log.publicKey,keys};
const pem=k=>k.export({type:'spki',format:'pem'});
const h1=digest(log[0]),h2=digest(log[1]);
const moduleUrl=new URL('../../dist-lib/index.js',import.meta.url).href;
writeFileSync(input,JSON.stringify({path,trust:{...trust,logKey:pem(trust.logKey),keys:Object.fromEntries(Object.entries(keys).map(([n,k])=>[n,pem(k)]))},head:h1,record:log[1],snapshot:s2}));
const worker=`
import {readFileSync} from 'node:fs';
import {createPublicKey} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {SqliteOptimizationHistory} from '${moduleUrl}';
const f=JSON.parse(readFileSync(process.argv[1],'utf8'));
const t={...f.trust,logKey:createPublicKey(f.trust.logKey),keys:Object.fromEntries(Object.entries(f.trust.keys).map(([n,k])=>[n,createPublicKey(k)]))};
if(process.argv[2]==='crash'){
 const db=new DatabaseSync(f.path);db.exec('BEGIN IMMEDIATE');db.prepare("UPDATE optimization_history SET snapshot='{}' WHERE sequence=0").run();process.stdout.write('READY\\n');await new Promise(()=>{setInterval(()=>{},1000)});
}else{
 const db=new SqliteOptimizationHistory(f.path);console.log(JSON.stringify(db.append(t,f.head,f.record,f.snapshot)));db.close();
}
`;
function launch(mode){
 const child=spawn(process.execPath,['--input-type=module','-e',worker,input,mode],{stdio:['ignore','pipe','pipe']});
 let out='',err='';
 child.stdout.on('data',d=>{out+=d;if(mode==='crash'&&out.includes('READY'))child.kill('SIGKILL');});
 child.stderr.on('data',d=>err+=d);
 return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{child.kill('SIGKILL');reject(new Error('worker timeout'));},20000);child.on('error',e=>{clearTimeout(timer);reject(e)});child.on('close',(code,signal)=>{clearTimeout(timer);resolve({code,signal,out,err});});});
}
let db;
try{
 db=new SqliteOptimizationHistory(path);assert.equal(db.append(trust,null,log[0],s1).status,'PERSISTED');db.close();db=undefined;
 const start=performance.now(),workers=await Promise.all(Array.from({length:8},()=>launch('append')));
 for(const w of workers)assert.equal(w.code,0,w.err);
 const statuses=workers.map(w=>JSON.parse(w.out).status);
 assert.equal(statuses.filter(s=>s==='PERSISTED').length,1);assert.equal(statuses.filter(s=>s==='REJECTED').length,7);
 const elapsedMs=performance.now()-start;
 const crash=await launch('crash');assert.equal(crash.signal,'SIGKILL');assert.match(crash.out,/READY/);
 db=new SqliteOptimizationHistory(path);const z=db.restore(trust,h2);assert.equal(z.status,'VERIFIED');assert.deepEqual(z.history.map(h=>h.result),results.slice(0,2));
 assert.equal(db.append(trust,h2,log[2],s3).status,'PERSISTED');
 assert.equal(db.restore(trust,digest(log[2])).status,'VERIFIED');
 console.log(JSON.stringify({benchmark:'optimization-stress',workers:8,persisted:1,rejected:7,elapsedMs,crashRollback:true,recovery:true,passed:true}));
}finally{db?.close();rmSync(dir,{recursive:true,force:true});}
