import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,deriveEpistemicScores,evaluatePolicyBoundEpistemicModel as evaluate} from '../../dist-lib/index.js';
const [e,m,p,x]=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
const c={matter:'m',claim:'c',at:10,minimumOrigins:2};
const records=['a','b'].map(origin=>signAudit({origin,score:4,matter:'m',claim:'c',availableAt:8,support:true},e.privateKey));
const d=deriveEpistemicScores(records,e.publicKey,c);
const policy=(extra={},key=p.privateKey)=>signAudit({kind:'epistemic-policy-v1',contextDigest:digest(c),threshold:.95,issuedAt:7,...extra},key);
const good=policy();
const model=(extra={},key=m.privateKey)=>signAudit({kind:'gaussian-equicorrelation-v1',populationDigest:d.populationDigest,contextDigest:digest(c),issuedAt:9,bounds:{lower:0,upper:1},policyDigest:digest(good),...extra},key);
const a=model();
const run=(att=a,pol=good,ctx=c,rs=records,keys=[e.publicKey,m.publicKey,p.publicKey])=>evaluate(rs,...keys,ctx,att,pol).status;
const cases=[['valid',run(),'SUPPORTED'],['shared key',run(a,good,c,records,[e.publicKey,e.publicKey,p.publicKey]),'INDETERMINATE'],['rogue policy',run(a,policy({},x.privateKey)),'INDETERMINATE'],['rogue model',run(model({},x.privateKey)),'INDETERMINATE'],['changed threshold',run(a,policy({threshold:.6})),'INDETERMINATE'],['future model',run(model({issuedAt:11})),'INDETERMINATE'],['pre-policy model',run(model({issuedAt:6})),'INDETERMINATE'],['wrong population',run(model({populationDigest:'wrong'})),'INDETERMINATE'],['wrong context',run(a,good,{...c,claim:'other'}),'INDETERMINATE'],['missing evidence',run(a,good,c,records.slice(0,1)),'INDETERMINATE'],['invalid bounds',run(model({bounds:{lower:1,upper:0}})),'INDETERMINATE'],['future policy',run(a,policy({issuedAt:11})),'INDETERMINATE']];
for(const [name,actual,expected] of cases){assert.equal(actual,expected,name);console.log(JSON.stringify({benchmark:'policy-epistemic',name,passed:true}));}
