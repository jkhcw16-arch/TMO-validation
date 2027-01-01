import {generateKeyPairSync} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {signAudit,verifyAudit} from '../../dist-lib/index.js';
const trusted=generateKeyPairSync('ed25519'), rogue=generateKeyPairSync('ed25519');
const rows=Array.from({length:5},(_,i)=>({origin:'source-'+i,availableAt:i===4?11:9,matter:'m'}));
const signed=rows.map(x=>signAudit(x,trusted.privateKey));
const forged=signAudit({...rows[0],origin:'fake'},rogue.privateKey);
const altered={...signed[0],payload:JSON.stringify({...rows[0],origin:'fake'})};
const scenarios=[['valid',signed.slice(0,3),true],['duplicates',[signed[0],signed[0],signed[1]],false],['rogue',[signed[0],signed[1],forged],false],['tamper',[signed[0],signed[1],altered],false],['future',[signed[0],signed[1],signed[4]],false],['wrong-matter',[signed[0],signed[1],signAudit({...rows[2],matter:'other'},trusted.privateKey)],false]];
const methods={unverified:rs=>new Set(rs.map(r=>JSON.parse(r.payload)).filter(x=>x.availableAt<=10&&x.matter==='m').map(x=>x.origin)).size>=3,authenticated:rs=>new Set(rs.filter(r=>verifyAudit(r,trusted.publicKey)).map(r=>JSON.parse(r.payload)).filter(x=>x.availableAt<=10&&x.matter==='m').map(x=>x.origin)).size>=3};
for(const [method,fn] of Object.entries(methods)){let correct=0,fp=0;const start=performance.now();for(let i=0;i<1000;i++)for(const [name,rs,expected] of scenarios){const actual=fn(rs);correct+=Number(actual===expected);fp+=Number(actual&&!expected);}console.log(JSON.stringify({benchmark:'authenticated-independence',method,cases:6000,correct,fp,ms:performance.now()-start}));if(method==='authenticated'&&correct!==6000)process.exitCode=1;}
