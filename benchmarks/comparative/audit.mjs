import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,verify} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {appendAudit,verifyLineage,digest} from '../../dist-lib/index.js';
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const chain='comparative-v1', t=[], b=[];
for(let i=0;i<32;i++){
 t.push(appendAudit(chain,i,t.at(-1)??null,{value:i},privateKey));
 const payload=JSON.stringify({chain,i,prev:b.length?hash(b.at(-1)):null,value:i});
 b.push({payload,signature:sign(null,Buffer.from(payload),privateKey).toString('base64')});
}
const th=digest(t.at(-1)),bh=hash(b.at(-1));
function baseline(records){try{return records.length>0&&hash(records.at(-1))===bh&&records.every((r,i)=>{const p=JSON.parse(r.payload);return p.chain===chain&&p.i===i&&p.prev===(i?hash(records[i-1]):null)&&verify(null,Buffer.from(r.payload),publicKey,Buffer.from(r.signature,'base64'));});}catch{return false;}}
function early(records){try{return records.length>0&&digest(records.at(-1))===th&&verifyLineage(records,chain,publicKey,th);}catch{return false;}}
const cases=[['intact',x=>x,true],['truncate',x=>x.slice(0,-1),false],['delete',x=>x.filter((_,i)=>i!==10),false],['reorder',x=>[x[1],x[0],...x.slice(2)],false],['duplicate',x=>[x[0],...x],false],['tamper',x=>x.map((r,i)=>i===10?{...r,payload:'{}'}:r),false]];
for(const [name,mutate,expected] of cases){
 const row={name,expected};
 for(const [label,records,check] of [['tmo',t,x=>verifyLineage(x,chain,publicKey,th)],['tmoEarly',t,early],['baseline',b,baseline]]){
 const input=mutate(records);const start=performance.now();let correct=0;
 for(let i=0;i<100;i++)correct+=Number(check(input)===expected);
 row[label]={correct,cases:100,ms:performance.now()-start};assert.equal(correct,100);
 }console.log(JSON.stringify(row));
}
