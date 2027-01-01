import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {appendAudit,signAudit,digest,carryEpistemicObligations,replayEpistemicLifecycle as replay} from '../../dist-lib/index.js';
const [k,v,a]=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const obs=(at,unresolved)=>({kind:'epistemic-observation-v1',scope:'m',at,unresolved});
const o=carryEpistemicObligations([],'m',1,['EVIDENCE'])[0];
const evidence=signAudit({kind:'epistemic-resolution-v1',obligationDigest:digest(o),verified:true,proofDigest:'a'.repeat(64),at:2},v.privateKey);
const approval=signAudit({kind:'epistemic-discharge-v1',obligationDigest:digest(o),evidenceDigest:digest(evidence),approved:true,at:3},a.privateKey);
const close={kind:'epistemic-discharge-event-v1',scope:'m',at:4,obligationId:o.id,evidence,approval};
const make=events=>{const rs=[];for(const data of events)rs.push(appendAudit('chain',rs.length,rs.at(-1)??null,data,k.privateKey));return rs;};
const run=(rs,head=digest(rs.at(-1)))=>replay(rs,'chain','m',head,k.publicKey,v.publicKey,a.publicKey);
const start=obs(1,['EVIDENCE']);
const good=run(make([start,close,obs(5,['EVIDENCE'])]));
assert.equal(good.status,'VERIFIED');assert.equal(good.open.length,1);assert.equal(good.resolved.length,1);assert.equal(good.open[0].openedAt,5);assert.equal(good.resolved[0].obligation.openedAt,1);assert.notEqual(digest({id:good.open[0].id,openedAt:5}),good.resolved[0].occurrence);
const closed=run(make([start,close]));assert.equal(closed.status,'VERIFIED');assert.equal(closed.open.length,0);assert.equal(closed.resolved.length,1);
const cases=[['duplicate discharge',[start,close,{...close,at:5}]],['stale reopened discharge',[start,close,obs(5,['EVIDENCE']),{...close,at:6}]],['unknown obligation',[obs(1,[]),close]],['retroactive',[start,obs(0,[])]],['equal time',[start,obs(1,[])]],['wrong scope',[start,{...close,scope:'other'}]],['forged approval',[start,{...close,approval:{...approval,payload:'{}'}}]],['unknown event',[start,{...close,kind:'unknown'}]]];
for(const [name,events] of cases){assert.equal(run(make(events)).status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'epistemic-lifecycle',name,passed:true}));}
const rs=make([start,close,obs(5,[])]);assert.equal(run(rs.slice(0,2),digest(rs.at(-1))).status,'INDETERMINATE');
console.log(JSON.stringify({benchmark:'epistemic-lifecycle',name:'conservation reopening and truncation',passed:true}));
