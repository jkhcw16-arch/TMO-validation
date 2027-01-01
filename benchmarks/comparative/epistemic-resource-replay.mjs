import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,carryEpistemicObligations,evaluateTemporalResourceDeficit,replayEpistemicResources} from '../../dist-lib/index.js';
const [a,v,k,x]=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
const o=carryEpistemicObligations([],'m',0,['RESOURCE'])[0], od=digest(o);
const assignment=signAudit({kind:'resource-assignment-v1',obligationDigest:od,responsible:'agency',unit:'hours',required:100,at:2},a.privateKey);
const delivery=(quantity,at=8)=>signAudit({kind:'resource-delivery-v1',assignmentDigest:digest(assignment),unit:'hours',deliveryId:'d',quantity,at},v.privateKey);
const d=delivery(100), partial=delivery(60);
const start={kind:'resource-assigned-v1',obligationDigest:od,at:2,assignment};
const delivered=(delivery,at=8)=>({kind:'resource-delivered-v1',obligationDigest:od,at,delivery});
const close=(ds,wrong=false,key=a.privateKey)=>{
 const accounting=evaluateTemporalResourceDeficit(o,9,assignment,ds,a.publicKey,v.publicKey);
 const evidence=signAudit({kind:'epistemic-resolution-v1',obligationDigest:od,verified:true,proofDigest:wrong?'0'.repeat(64):digest({assignment,deliveries:ds,accounting}),at:9},v.privateKey);
 const approval=signAudit({kind:'epistemic-discharge-v1',obligationDigest:od,evidenceDigest:digest(evidence),approved:true,at:9},key);
 return {kind:'resource-closed-v1',obligationDigest:od,at:9,evidence,approval};
};
const chain=events=>{const rs=[];for(const e of events)rs.push(appendAudit('resource',rs.length,rs.at(-1)??null,e,k.privateKey));return rs;};
const run=(events)=>{const rs=chain(events);return replayEpistemicResources(o,10,rs,'resource',digest(rs.at(-1)),k.publicKey,a.publicKey,v.publicKey);};
const valid=[start,delivered(d),close([d])];
const z=run(valid);assert.equal(z.status,'VERIFIED');assert.equal(z.closedAt,9);assert.equal(z.accounting.burden,800);assert.equal(z.accounting.residual,0);
console.log(JSON.stringify({benchmark:'resource-replay',name:'closed',burden:z.accounting.burden,passed:true}));
const p=run([start,delivered(partial)]);assert.equal(p.status,'VERIFIED');assert.equal(p.accounting.residual,40);assert.equal(p.closedAt,null);
console.log(JSON.stringify({benchmark:'resource-replay',name:'partial',passed:true}));
const rs=chain(valid), head=digest(rs.at(-1));
const replay=(records,ak=a.publicKey)=>replayEpistemicResources(o,10,records,'resource',head,k.publicKey,ak,v.publicKey);
for(const [name,result] of [['premature',run([start,delivered(partial),close([partial])])],['wrong proof',run([start,delivered(d),close([d],true)])],['rogue approval',run([start,delivered(d),close([d],false,x.privateKey)])],['reassignment',run([start,start])],['retroactive',run([start,delivered(delivery(100,1),1)])],['future',run([start,delivered(delivery(100,11),11)])],['postclosure',run([...valid,delivered(d,10)])],['truncated',replay(rs.slice(0,-1))],['tampered',replay([{...rs[0],payload:'{}'},...rs.slice(1)])],['shared key',replay(rs,k.publicKey)]]){
 assert.equal(result.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'resource-replay',name,passed:true}));
}
