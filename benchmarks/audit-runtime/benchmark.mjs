import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createPrivateKey, createPublicKey, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { execFileSync } from 'node:child_process';
import { Worker, isMainThread, workerData, parentPort } from 'node:worker_threads';
import { performance } from 'node:perf_hooks';
const root = path.resolve(process.env.TMO_REPO || '.');
const src = async name => import(pathToFileURL(path.join(root,'src/validation',name+'.ts')).href);
const { AuditRuntimeWriter } = await src('audit-runtime-writer');
const { AuditRuntime } = await src('audit-runtime');
const { SqliteAuditHistory } = await src('sqlite-audit-history');
const { appendAudit } = await src('audit-lineage');
const { signSnapshot } = await src('signed-snapshot-audit');
const { canonicalize, digest } = await src('canonical');
const { DEFAULT_AUDIT_RUNTIME_LIMITS: D, checkAuditRecordLimits, checkAuditHistoryLimits } = await src('audit-runtime-limits');
const script = fileURLToPath(import.meta.url);
// Explicitly public, deterministic TEST keys. Never use these keys for real audits.
function keys(tag) {
  const seed=createHash('sha256').update('TMO BENCHMARK ONLY '+tag).digest();
  const privateKey=createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed])});
  return {privateKey,publicKey:createPublicKey(privateKey)};
}
const L=keys('lineage'), S=keys('snapshot'), X=keys('unauthorized');
const value=(seq,pad=128,variant=0)=>({event:seq,status:seq%3===0?'INDETERMINATE':'VALID',limitations:['synthetic benchmark'],variant,padding:'x'.repeat(pad)});
const signed=(id,seq,prev,pad=128,variant=0,v)=>appendAudit(id,seq,prev,signSnapshot(v??value(seq,pad,variant),S.privateKey),L.privateKey);
const trust=(id,head)=>({chainId:id,lineageKey:L.publicKey,snapshotKey:S.publicKey,expectedHead:head});
const bytes=r=>Buffer.byteLength(canonicalize(r));
const disk=p=>['','-wal','-shm','-journal'].reduce((s,x)=>s+(fs.existsSync(p+x)?fs.statSync(p+x).size:0),0);
const mb=n=>n/1048576;
const memory=()=>{const m=process.memoryUsage();return {rssMiB:mb(m.rss),heapUsedMiB:mb(m.heapUsed),externalMiB:mb(m.external),maxRssMiB:process.resourceUsage().maxRSS/1024}};
function measure(fn) {
  global.gc?.();
  const before=memory(), c=process.cpuUsage(), t=performance.now();
  const result=fn();
  const elapsedMs=performance.now()-t,cpu=process.cpuUsage(c),after=memory();
  return {result,metrics:{elapsedMs,cpuMs:(cpu.user+cpu.system)/1000,before,after}};
}
function sameReplay(result,records,id) {
  assert.equal(result.status,'VERIFIED',JSON.stringify(result));
  assert.equal(result.history.length,records.length);
  assert.equal(result.history.head,digest(records.at(-1)));
  assert.equal(result.history.chainId,id);
  for(let i=0;i<records.length;i++){
    const e=result.history.entries[i],inner=JSON.parse(JSON.parse(records[i].payload).data.payload).snapshot;
    assert.equal(e.sequence,i);assert.equal(e.recordDigest,digest(records[i]));
    assert.equal(e.snapshot.digest,inner.digest);assert.deepEqual(e.snapshot.value,inner.value);
    assert(Object.isFrozen(e.snapshot.value));
  }
}
function seed(dbPath,chains,limits=D) {
  // Fixture construction only: direct inserts are NOT benchmarked nor proposed production APIs.
  // Every seeded chain is independently reconstructed through the real runtime before measurements.
  const h=new SqliteAuditHistory(dbPath,limits);h.close();
  const db=new DatabaseSync(dbPath);
  db.exec('BEGIN IMMEDIATE');
  const insert=db.prepare('INSERT INTO audit_history VALUES (?,?,?,?)');
  const cp=db.prepare('INSERT INTO history_checkpoints VALUES (?,?,?)');
  for(const [id,rs] of Object.entries(chains)){
    assert.equal(checkAuditHistoryLimits(rs,limits).status,'WITHIN_LIMITS');
    rs.forEach((r,i)=>insert.run(id,i,canonicalize(r),digest(r)));
    cp.run(id,rs.length,digest(rs.at(-1)));
  }
  db.exec('COMMIT');db.close();
}
function fixture(id,n,pad=128) {let rs=[];for(let i=0;i<n;i++)rs.push(signed(id,i,rs.at(-1)??null,pad));return rs;}
function clone(p){const q=p+'.trial';fs.copyFileSync(p,q);return q;}
function status(r){return {status:r.status,reason:r.reason,sequence:r.sequence,head:r.head};}
function opReplay(h,id,rs,limits=D){return new AuditRuntime(h,limits).reconstruct(trust(id,digest(rs.at(-1))));}
function checkPersisted(h,id,rs,limits=D){assert.deepEqual(h.readCheckpoint(id),{length:rs.length,head:digest(rs.at(-1))});sameReplay(opReplay(h,id,rs,limits),rs,id);}
function sizeFor(id,seq,prev,target) {
  let r=signed(id,seq,prev,0), pad=target-bytes(r);
  assert(pad>=0);r=signed(id,seq,prev,pad);assert.equal(bytes(r),target);return r;
}
function runPoint(job){
  const {dbPath,fixturePath,id,limits=D,repeats,allowReject=false,expectedStatus='COMMITTED',label}=job;
  const {records,candidate}=JSON.parse(fs.readFileSync(fixturePath,'utf8'));
  const initial=new SqliteAuditHistory(dbPath,limits);
  const replay=[],append=[];
  // First replay also verifies that this direct fixture equals the signed manifest.
  for(let i=0;i<repeats;i++){
    const {result,metrics}=measure(()=>opReplay(initial,id,records,limits));
    replay.push(metrics);sameReplay(result,records,id);
  }
  initial.close();
  for(let i=0;i<repeats;i++){
    const p=clone(dbPath),h=new SqliteAuditHistory(p,limits),w=new AuditRuntimeWriter(h,limits);
    const before=disk(p),{result,metrics}=measure(()=>w.append(candidate,trust(id,digest(records.at(-1)))));
    assert.equal(result.status,expectedStatus,JSON.stringify(result));
    const final=result.status==='COMMITTED'?[...records,candidate]:records;
    if(result.status==='COMMITTED') {assert.equal(result.sequence,records.length);assert.equal(result.head,digest(candidate));}
    h.close();
    const after=disk(p),reopened=new SqliteAuditHistory(p,limits);
    checkPersisted(reopened,id,final,limits);reopened.close();fs.rmSync(p);
    append.push({...metrics,...status(result),diskBefore:before,diskAfter:after,diskDelta:after-before});
  }
  return {label,historyLength:records.length,recordBytes:bytes(candidate),historyBytes:checkAuditHistoryLimits(records,limits).bytes,limits,replay,append,expectedStatus,fixtureDbBytes:disk(dbPath)};
}
function runSequential(dir,n=40){
  const p=path.join(dir,'sequential.db'),h=new SqliteAuditHistory(p),w=new AuditRuntimeWriter(h);
  const id='seq',rs=fixture(id,n),out=[];
  for(let i=0;i<n;i++){
    const r=rs[i];
    const {result,metrics}=measure(()=>i===0?w.initialize(r,{...trust(id,digest(r)),expectedGenesisHead:digest(r)}):w.append(r,trust(id,digest(rs[i-1]))));
    assert.equal(result.status,'COMMITTED');out.push({sequence:i,...metrics,diskBytes:disk(p)});
  }
  h.close();const r=new SqliteAuditHistory(p);checkPersisted(r,id,rs);r.close();
  return out;
}
function countScans(dir){
  const p=path.join(dir,'count.db'),id='count',records=fixture(id,20);seed(p,{[id]:records});
  const h=new SqliteAuditHistory(p),w=new AuditRuntimeWriter(h),stats={};
  for(const [proto,name] of [[SqliteAuditHistory.prototype,'readRecords'],[SqliteAuditHistory.prototype,'restore'],[SqliteAuditHistory.prototype,'verifyStoredState'],[AuditRuntime.prototype,'reconstruct']]){
    const real=proto[name];assert.equal(typeof real,'function');stats[name]={calls:0,rows:0};
    proto[name]=function(...args){stats[name].calls++;let r=real.apply(this,args);if(Array.isArray(r))stats[name].rows+=r.length;return r;};
  }
  assert.equal(w.append(signed(id,20,records.at(-1)),trust(id,digest(records.at(-1)))).status,'COMMITTED');
  h.close();return stats;
}
async function concurrent(job){
  const {dbPath,id,records,contenders,distinct}=job;
  const gate=new Int32Array(new SharedArrayBuffer(8));
  const jobs=Array.from({length:contenders},(_,i)=>{
    const chain=distinct?id+i:id, rs=records[chain];
    const candidate=signed(chain,rs.length,rs.at(-1),128,i);
    return {dbPath,chain,candidate,head:digest(rs.at(-1)),gate:gate.buffer};
  });
  const ws=jobs.map(data=>new Worker(script,{workerData:data}));
  const results=ws.map((w)=>new Promise((resolve,reject)=>{w.on('message',resolve);w.on('error',reject);w.on('exit',c=>{if(c)reject(Error('worker exit '+c));});}));
  // Wait until each worker opens its own SQLite connection and is at the barrier.
  const deadline=Date.now()+30000;
  while(Atomics.load(gate,0)<contenders){if(Date.now()>deadline)throw Error('barrier timeout');await new Promise(r=>setTimeout(r,5));}
  const t=performance.now();Atomics.store(gate,1,1);Atomics.notify(gate,1);
  const responses=await Promise.all(results),wallMs=performance.now()-t;
  await Promise.all(ws.map(w=>new Promise(resolve=>{if(w.threadId===-1)resolve();else w.once('exit',resolve);})));
  const h=new SqliteAuditHistory(dbPath);
  const finals=[];
  for(const [chain,rs] of Object.entries(records)){
    const checkpoint=h.readCheckpoint(chain);
    assert.equal(checkpoint.length,rs.length+1);
    const matched=jobs.find(j=>j.chain===chain&&digest(j.candidate)===checkpoint.head);
    assert(matched);checkPersisted(h,chain,[...rs,matched.candidate]);
    finals.push({chain,checkpoint});
  }
  h.close();
  assert(responses.filter(x=>x.status==='COMMITTED').length<=(distinct?contenders:1));
  if(distinct)assert.equal(responses.filter(x=>x.status==='COMMITTED').length,contenders);
  return {contenders,distinct,wallMs,responses,finals,processMemory:memory()};
}
async function child(){
  if(!isMainThread){
    const {dbPath,chain,candidate,head,gate}=workerData;
    const h=new SqliteAuditHistory(dbPath),w=new AuditRuntimeWriter(h);
    const barrier=new Int32Array(gate);Atomics.add(barrier,0,1);Atomics.wait(barrier,1,0);
    const t=performance.now(),result=w.append(candidate,trust(chain,head));
    const elapsedMs=performance.now()-t;h.close();parentPort.postMessage({...status(result),elapsedMs,chain});
    return;
  }
  const [mode,jobPath]=process.argv.slice(2),job=JSON.parse(fs.readFileSync(jobPath,'utf8'));
  let result;
  if(mode==='point')result=runPoint(job);
  if(mode==='sequential')result=runSequential(job.dir);
  if(mode==='counts')result=countScans(job.dir);
  if(mode==='concurrent')result=await concurrent(job);
  console.log(JSON.stringify(result));
}
function runChild(mode,job,dir){
  const p=path.join(dir,'job.json');fs.writeFileSync(p,JSON.stringify(job));
  const output=execFileSync(process.execPath,[...process.execArgv,script,mode,p],{encoding:'utf8',maxBuffer:30*1024*1024,timeout:240000,env:{...process.env,TMO_REPO:root}});
  return JSON.parse(output);
}
function boundaries(dir,output){
  const id='boundary';const rs=fixture(id,1);
  // Default record-byte boundary, including signed envelope overhead.
  for(const delta of [-1,0,1]){
    const candidate=sizeFor(id,1,rs[0],D.maxRecordBytes+delta);
    point('default-record-'+delta,rs,candidate,D,1,delta>0?'REJECTED':'COMMITTED');
  }
  // Exact configured structural boundaries, with actual nested signed snapshot input.
  const checks=[
    ['maxChainIdBytes',32,(n)=>'i'.repeat(n),null],
    ['maxStringBytes',2048,null,(n)=>({padding:'x'.repeat(n)})],
    ['maxDepth',8,null,(n)=>{let x=0;for(let i=0;i<n;i++)x={x};return x;}],
    ['maxArrayLength',8,null,(n)=>Array(n).fill(0)],
    ['maxObjectKeys',8,null,(n)=>Object.fromEntries(Array.from({length:n},(_,i)=>['k'+i,i]))],
    ['maxNodes',64,null,(n)=>Array(n).fill(0)],
  ];
  // For structural checks, binary-search maximum admissible user-value size under each
  // configured limit using actual initialize(), then test edge on independent DBs.
  for(const [key,cap,idMaker,makeValue] of checks){
    let limits={...D,[key]:cap};
    function trial(n,tag){
      const cid=idMaker?idMaker(n):'shape',r=signed(cid,0,null,0,0,makeValue?makeValue(n):{x:0});
      const p=path.join(dir,'shape.db');fs.rmSync(p,{force:true});
      const h=new SqliteAuditHistory(p,limits),w=new AuditRuntimeWriter(h,limits);
      const {result,metrics}=measure(()=>w.initialize(r,{...trust(cid,digest(r)),expectedGenesisHead:digest(r)}));
      if(result.status==='COMMITTED')checkPersisted(h,cid,[r],limits);else assert.equal(h.readCheckpoint(cid),null);
      h.close();fs.rmSync(p);return {n,tag,...status(result),...metrics,recordBytes:bytes(r)};
    }
    let lo=0,hi=cap*2+16;
    while(lo+1<hi){const m=Math.floor((lo+hi)/2);if(trial(m,'search').status==='COMMITTED')lo=m;else hi=m;}
    const edge=[lo-1,lo,lo+1].filter(n=>n>=0).map(n=>trial(n,'edge'));
    assert.equal(edge.at(-2).status,'COMMITTED');assert.equal(edge.at(-1).status,'REJECTED');
    output.structural.push({key,cap,limits,edge});console.log('structural',key,lo);
  }
  function point(label,records,candidate,limits,repeats,expectedStatus){
    const res=makePoint(dir,label,id,records,candidate,limits,repeats,expectedStatus);output.points.push(res);save(output);
  }
}
function makePoint(dir,label,id,records,candidate,limits,repeats,expectedStatus='COMMITTED'){
  const dbPath=path.join(dir,'fixture.db'),fixturePath=path.join(dir,'fixture.json');
  fs.rmSync(dbPath,{force:true});seed(dbPath,{[id]:records},limits);
  fs.writeFileSync(fixturePath,JSON.stringify({records,candidate}));
  const res=runChild('point',{dbPath,fixturePath,id,limits,repeats,expectedStatus,label},dir);
  console.log(label,'n=',records.length,'append=',res.append.map(x=>x.elapsedMs.toFixed(1)).join(','),'replay=',res.replay.map(x=>x.elapsedMs.toFixed(1)).join(','),expectedStatus);
  return res;
}
const outPath=path.resolve(process.env.TMO_RESULTS || 'results.json');
function save(o){fs.writeFileSync(outPath,JSON.stringify(o,null,2)+'\n');}
async function parent(){
  const head=execFileSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
  const expected=process.env.TMO_EXPECTED_REVISION || '416dd25f5d87bee017aa8e4a40fb0d4549038bac';
  assert.match(expected,/^[0-9a-f]{40}$/,'Expected revision must be a full SHA');
  assert.equal(head,expected,'Checked-out source differs from the pinned revision');
  assert.equal(execFileSync('git',['-C',root,'status','--porcelain','--untracked-files=all','--','src/validation'],{encoding:'utf8'}).trim(),'','Validation sources must be clean');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tmo-bench-'));
  const out={revision:head,started:new Date().toISOString(),environment:{versions:process.versions,platform:process.platform,arch:process.arch,cpus:os.cpus().length,availableParallelism:os.availableParallelism(),cpuModel:os.cpus()[0]?.model,memoryBytes:os.totalmem(),execArgv:process.execArgv},defaults:D,points:[],structural:[],concurrency:[],errors:[]};
  const attempt=async(name,fn)=>{try{await fn();}catch(e){out.errors.push({name,error:String(e),stderr:e.stderr?.toString()});console.error('FAILED',name,String(e));}finally{save(out);}};
  try{
    const id='benchmark';
    for(const n of [1,10,100,500,999,1000])await attempt('length-'+n,()=>{
      const rs=fixture(id,n);out.points.push(makePoint(dir,'length-'+n,id,rs,signed(id,n,rs.at(-1)),D,n>=500?3:7,n===1000?'REJECTED':'COMMITTED'));
    });
    await attempt('sequential',()=>{out.sequential=runChild('sequential',{dir},dir);console.log('sequential complete');});
    await attempt('counts',()=>{out.counts=runChild('counts',{dir},dir);console.log('scan counts',JSON.stringify(out.counts));});
    for(const pad of [4096,65536]) await attempt('payload-'+pad,()=>{
      const rs=fixture(id,100,pad);out.points.push(makePoint(dir,'payload-'+pad,id,rs,signed(id,100,rs.at(-1),pad),D,3));
    });
    for(const distinct of [false,true])for(const contenders of [2,4])for(let trial=0;trial<3;trial++)await attempt('concurrency-'+distinct+'-'+contenders+'-'+trial,async()=>{
      const p=path.join(dir,'concurrent.db');fs.rmSync(p,{force:true});
      const records=Object.fromEntries(Array.from({length:distinct?contenders:1},(_,i)=>{const chain=distinct?'race'+i:'race';return [chain,fixture(chain,50)];}));
      seed(p,records);const res=runChild('concurrent',{dbPath:p,id:'race',records,contenders,distinct},dir);
      out.concurrency.push({...res,trial,historyLength:50});console.log('concurrency',distinct,contenders,trial,res.responses.map(x=>x.status).join(','),res.wallMs.toFixed(1));
    });
    await attempt('boundaries',()=>boundaries(dir,out));
    // Default total-history byte cap: 32 MiB with variable last record. Each record independently bounded.
    for(const delta of [-1,0,1])await attempt('default-history-bytes-'+delta,()=>{
      const id='bytecap',rs=[];let total=2;const target=D.maxHistoryBytes+delta;
      while(target-total>D.maxRecordBytes+1){
        const r=sizeFor(id,rs.length,rs.at(-1)??null,D.maxRecordBytes-4096);total+=bytes(r)+(rs.length?1:0);rs.push(r);
      }
      const candidate=sizeFor(id,rs.length,rs.at(-1),target-total-1);
      assert.equal(total+1+bytes(candidate),target);
      out.points.push(makePoint(dir,'default-history-bytes-'+delta,id,rs,candidate,D,1,delta>0?'REJECTED':'COMMITTED'));
    });
    // Tamper with a historical row, use the known independent expected head, reject replay and append.
    await attempt('tamper',()=>{
      const id='tamper',rs=fixture(id,10),p=path.join(dir,'tamper.db');seed(p,{[id]:rs});
      const db=new DatabaseSync(p);db.prepare('UPDATE audit_history SET record_digest=? WHERE sequence=2').run('0'.repeat(64));db.close();
      const h=new SqliteAuditHistory(p),w=new AuditRuntimeWriter(h);
      const a=measure(()=>opReplay(h,id,rs)),b=measure(()=>w.append(signed(id,10,rs.at(-1)),trust(id,digest(rs.at(-1)))));
      assert.equal(a.result.status,'UNVERIFIED');assert.equal(b.result.status,'REJECTED');assert.equal(h.readCheckpoint(id).length,10);h.close();
      out.tamper={replay:a,append:b};console.log('tamper rejected');
    });
  }finally{out.finished=new Date().toISOString();save(out);fs.rmSync(dir,{recursive:true,force:true});}
  if(out.errors.length)process.exitCode=1;
}
if(!isMainThread||process.argv.length>2)await child();else await parent();
