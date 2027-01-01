import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,carryEpistemicObligations,verifyEpistemicDischarge as verify} from '../../dist-lib/index.js';
const [v,a,x]=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const o=carryEpistemicObligations([],'m',1,['EVIDENCE'])[0];
const evidence=(extra={},key=v.privateKey)=>signAudit({kind:'epistemic-resolution-v1',obligationDigest:digest(o),verified:true,proofDigest:'a'.repeat(64),at:2,...extra},key);
const e=evidence();
const approval=(ev=e,extra={},key=a.privateKey)=>signAudit({kind:'epistemic-discharge-v1',obligationDigest:digest(o),evidenceDigest:digest(ev),approved:true,at:3,...extra},key);
const p=approval();
const run=(ev=e,ap=p,ob=o,at=4,vk=v.publicKey,ak=a.publicKey)=>verify(ob,at,ev,ap,vk,ak).status;
const cases=[['valid',run(),'RESOLUTION_ATTESTED'],['rogue approval',run(e,approval(e,{},x.privateKey))],['rogue evidence',run(evidence({},x.privateKey))],['shared key',run(e,approval(e,{},v.privateKey),o,4,v.publicKey,v.publicKey)],['stale',run(e,p,{...o,lastObservedAt:3})],['cross obligation',run(e,p,carryEpistemicObligations([],'other',1,['EVIDENCE'])[0])],['future approval',run(e,approval(e,{at:5}))],['approval before evidence',run(e,approval(e,{at:1}))],['denied approval',run(e,approval(e,{approved:false}))],['substituted evidence',run(evidence({proofDigest:'b'.repeat(64)}))],['invalid proof',run(evidence({proofDigest:'bad'}))],['tampered approval',run(e,{...p,payload:'{}'})]];
for(const [name,actual,expected='INDETERMINATE'] of cases){assert.equal(actual,expected,name);console.log(JSON.stringify({benchmark:'epistemic-discharge',name,passed:true}));}
