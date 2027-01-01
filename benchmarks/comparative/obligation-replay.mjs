import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {appendAudit,digest,replayEpistemicObligations as replay} from '../../dist-lib/index.js';
const k=generateKeyPairSync('ed25519'), rogue=generateKeyPairSync('ed25519');
const make=(events)=>{const records=[];for(const data of events)records.push(appendAudit('chain',records.length,records.at(-1)??null,data,k.privateKey));return records;};
const event=(at,unresolved,scope='m')=>({kind:'epistemic-observation-v1',scope,at,unresolved});
const records=make([event(1,['EVIDENCE']),event(2,[]),event(3,['MODEL'])]);
const head=digest(records.at(-1));
const run=(rs=records,h=head,key=k.publicKey,scope='m')=>replay(rs,'chain',key,h,scope);
const good=run();assert.equal(good.status,'VERIFIED');assert.equal(good.obligations.length,2);
const cases=[['truncated',run(records.slice(0,2))],['reordered',run([records[1],records[0],records[2]])],['tampered',run([{...records[0],payload:'{}'},...records.slice(1)])],['wrong key',run(records,head,rogue.publicKey)],['wrong scope',run(records,head,k.publicKey,'other')],['empty',run([])]];
for(const [name,events] of [['retroactive',[event(2,[]),event(1,[])]],['cross scope',[event(1,[]),event(2,[],'other')]],['malformed',[event(1,[42])]]]){const rs=make(events);cases.push([name,run(rs,digest(rs.at(-1)))]);}
for(const [name,result] of cases){assert.equal(result.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'obligation-replay',name,passed:true}));}
console.log(JSON.stringify({benchmark:'obligation-replay',name:'valid conservation',passed:true}));
