import {evaluateEDAuthorization} from '../../dist-lib/profiles/ed/ed-authorization.js';
import {performance} from 'node:perf_hooks';
import {writeFileSync} from 'node:fs';
const day=n=>new Date(Date.UTC(2026,0,n)).toISOString();
const resources=[{id:'m',type:'EDMatter'}];
const base={id:'a',type:'EDAuthorizationRecord',matterId:'m',subjectActorRef:'actor',grantedByRef:'grantor',status:'AUTHORIZED',scope:{matterId:'m',actions:['REVIEW'],resourceIds:[],dataSourceIds:[],custodianIds:[],limitationRefs:[],effectiveFrom:day(5),effectiveUntil:day(20)},bases:[{basisType:'COURT_ORDER',authorityRef:'order',sourceRefs:['source']}],issuedAt:day(5),revokedAt:null,derivationId:'d',auditRef:'audit'};
const cases=Array.from({length:1000},(_,i)=>{const at=i%28+1,actor=i%7!==0,action=i%11!==0,revoked=i%5===0,missing=i%13===0;return {at,actor,action,revoked,missing,expected:missing||!actor?'INDETERMINATE':!action||at<5||at>20||(revoked&&at>=15)?'DENIED':'AUTHORIZED'}});
const start=performance.now();
const outcomes=cases.map(c=>evaluateEDAuthorization({actorRef:c.actor?'actor':'other',action:c.action?'REVIEW':'DELETE',matterId:'m',resourceId:null,dataSourceId:null,custodianId:null,at:day(c.at)},c.missing?[]:[{...base,revokedAt:c.revoked?day(15):null}],resources).status);
const ms=performance.now()-start;
const mismatches=cases.flatMap((c,i)=>outcomes[i]===c.expected?[]:[{i,expected:c.expected,actual:outcomes[i]}]);
console.log(JSON.stringify({engine:'TMO-ED',cases:cases.length,correct:cases.length-mismatches.length,ms,mismatches:mismatches.slice(0,10)}));
if(mismatches.length)process.exitCode=1;
writeFileSync(process.argv[2],JSON.stringify(cases));

 // Diagnostic probes: proposed safety invariants, not established contract requirements.
const req={actorRef:'actor',action:'REVIEW',matterId:'m',resourceId:null,dataSourceId:null,custodianId:null,at:day(10)};
const late={...base,issuedAt:day(15)};
const deny={...base,id:'deny',status:'NOT_AUTHORIZED'};
const probes=[
 ['retroactive-issuance',[late]],
 ['grant-before-denial',[base,deny]],
 ['denial-before-grant',[deny,base]],
 ['missing-basis',[{...base,bases:[]}]],
 ['duplicate-basis',[{...base,bases:[base.bases[0],base.bases[0]]}]]
];
for(const [name,records] of probes)console.log(JSON.stringify({probe:name,decision:evaluateEDAuthorization(req,records,resources)}));

const required=new Map([['retroactive-issuance','DENIED'],['grant-before-denial','INDETERMINATE'],['denial-before-grant','INDETERMINATE'],['missing-basis','INDETERMINATE']]);
probes.push(['unrelated-denial',[base,{...deny,scope:{...deny.scope,actions:['DELETE']}}]],['future-denial',[base,{...deny,issuedAt:day(15)}]]);
required.set('unrelated-denial','AUTHORIZED');required.set('future-denial','AUTHORIZED');
for(const [name,records] of probes){if(!required.has(name))continue;const actual=evaluateEDAuthorization(req,records,resources).status;const expected=required.get(name);console.log(JSON.stringify({assertion:name,actual,expected,pass:actual===expected}));if(actual!==expected)process.exitCode=1;}
