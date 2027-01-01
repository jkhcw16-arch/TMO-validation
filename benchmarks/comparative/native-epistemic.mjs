import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,evaluateEpistemicCorroboration as evaluate} from '../../dist-lib/index.js';
const k=generateKeyPairSync('ed25519'), rogue=generateKeyPairSync('ed25519');
const c={matter:'m',claim:'c',at:10,minimumOrigins:3};
const s=(origin,extra={},key=k.privateKey)=>signAudit({matter:'m',claim:'c',availableAt:9,support:true,origin,...extra},key);
const a=s('a'),b=s('b'),d=s('d');
const cases=[['valid',[a,b,d],'SUPPORTED'],['duplicate',[a,b,a],'INDETERMINATE'],['future',[a,b,s('d',{availableAt:11})],'INDETERMINATE'],['matter',[a,b,s('d',{matter:'other'})],'INDETERMINATE'],['claim',[a,b,s('d',{claim:'other'})],'INDETERMINATE'],['rogue',[a,b,s('d',{},rogue.privateKey)],'INDETERMINATE'],['tamper',[a,b,{...d,payload:a.payload}],'INDETERMINATE'],['contradiction',[a,b,d,s('e',{support:false})],'INDETERMINATE'],['reverse contradiction',[s('e',{support:false}),a,b,d],'INDETERMINATE'],['empty',[],'INDETERMINATE']];
for(const [name,records,expected] of cases){assert.equal(evaluate(records,k.publicKey,c).status,expected,name);console.log(JSON.stringify({benchmark:'native-epistemic',name,passed:true}));}
assert.equal(evaluate([a,b,d],k.publicKey,{...c,minimumOrigins:0}).status,'INDETERMINATE');
console.log(JSON.stringify({benchmark:'native-epistemic',name:'invalid threshold',passed:true}));
