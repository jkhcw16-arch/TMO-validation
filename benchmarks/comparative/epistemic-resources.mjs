import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,carryEpistemicObligations,evaluateEpistemicResources as evaluate} from '../../dist-lib/index.js';
const [a,v,x]=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const o=carryEpistemicObligations([],'m',1,['RESOURCE'])[0];
const assignment=signAudit({kind:'resource-assignment-v1',obligationDigest:digest(o),responsible:'agency',unit:'hours',required:100,at:2},a.privateKey);
const delivery=(quantity,extra={},key=v.privateKey)=>signAudit({kind:'resource-delivery-v1',assignmentDigest:digest(assignment),unit:'hours',deliveryId:'d',quantity,at:3,...extra},key);
const run=(ds,as=assignment,ob=o,vk=v.publicKey)=>evaluate(ob,5,as,ds,a.publicKey,vk);
for(const q of [0,60,100,120]){const z=run(q?[delivery(q)]:[]);assert.equal(z.status,'ACCOUNTED');assert.equal(z.required,z.credited+z.residual);assert.equal(z.delivered,z.credited+z.surplus);assert.equal(z.residual,Math.max(0,100-q));console.log(JSON.stringify({benchmark:'epistemic-resources',quantity:q,passed:true}));}
const d=delivery(60);
const cases=[['duplicate',run([d,d])],['wrong unit',run([delivery(60,{unit:'dollars'})])],['future',run([delivery(60,{at:6})])],['preassignment',run([delivery(60,{at:1})])],['negative',run([delivery(-1)])],['fractional',run([delivery(.5)])],['rogue signer',run([delivery(60,{},x.privateKey)])],['wrong assignment',run([delivery(60,{assignmentDigest:'wrong'})])],['shared key',run([],assignment,o,a.publicKey)],['wrong obligation',run([],assignment,{...o,lastObservedAt:2})],['tampered assignment',run([],{...assignment,payload:'{}'})]];
for(const [name,z] of cases){assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'epistemic-resources',name,passed:true}));}
