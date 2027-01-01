import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,carryEpistemicObligations,evaluateTemporalResourceDeficit as evaluate} from '../../dist-lib/index.js';
const [a,v]=Array.from({length:2},()=>generateKeyPairSync('ed25519'));
const o=carryEpistemicObligations([],'m',0,['RESOURCE'])[0];
const assignment=signAudit({kind:'resource-assignment-v1',obligationDigest:digest(o),responsible:'agency',unit:'hours',required:100,at:2},a.privateKey);
const delivery=(quantity,at,id='d')=>signAudit({kind:'resource-delivery-v1',assignmentDigest:digest(assignment),unit:'hours',deliveryId:id,quantity,at},v.privateKey);
const run=ds=>evaluate(o,10,assignment,ds,a.publicKey,v.publicKey);
for(const [name,ds,burden,residual] of [['immediate',[delivery(100,2)],200,0],['delayed',[delivery(100,8)],800,0],['partial',[delivery(60,4)],640,40],['none',[],1000,100],['staged',[delivery(60,4),delivery(40,8,'e')],560,0],['surplus',[delivery(120,2)],200,0],['reordered',[delivery(40,8,'e'),delivery(60,4)],560,0]]){
const z=run(ds);assert.equal(z.status,'ACCOUNTED');assert.equal(z.burden,burden);assert.equal(z.residual,residual);assert.equal(z.preassignmentBurden,200);assert.equal(z.postassignmentBurden,burden-200);console.log(JSON.stringify({benchmark:'resource-time',name,burden:z.burden,residual:z.residual,passed:true}));}
for(const [name,ds] of [['future',[delivery(100,11)]],['duplicate',[delivery(50,4),delivery(50,4)]],['preassignment',[delivery(100,1)]]]){assert.equal(run(ds).status,'INDETERMINATE');console.log(JSON.stringify({benchmark:'resource-time',name,passed:true}));}
