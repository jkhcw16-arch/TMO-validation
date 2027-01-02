import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance,evaluateComplementaryRoles} from '../../dist-lib/index.js';
const [a,v,k,x]=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
const event=(kind,at,quantity,extra={})=>({kind,at,attestation:signAudit({kind,at,quantity,scope:'m',chainId:'g',prime:2,unit:'hours',responsible:'agency',...(kind==='delivery'?{deliveryId:'d'}:{}),...extra},kind==='requirement'?a.privateKey:v.privateKey)});
const rs=[];for(const e of [event('requirement',0,100),event('delivery',4,40),event('requirement',5,20,{prime:7,unit:'visits'})])rs.push(appendAudit('g',rs.length,rs.at(-1)??null,e,k.privateKey));
const head=digest(rs.at(-1)),g=replayDynamicGovernance(rs,'g',head,'m',10,k.publicKey,a.publicKey,v.publicKey);
assert.equal(g.status,'VERIFIED');
const domains=[{prime:2,unit:'hours',protector:'agency',individualDuty:20,protectiveDuty:40},{prime:7,unit:'visits',protector:'agency',individualDuty:0,protectiveDuty:20}];
const allocation=(extra={},key=a.privateKey)=>signAudit({kind:'complementary-roles-v1',governanceDigest:digest(g),scope:'m',chainId:'g',at:10,individual:'person',domains,...extra},key);
const run=(al=allocation(),direction=-1)=>evaluateComplementaryRoles(rs,'g',head,'m',10,k.publicKey,a.publicKey,v.publicKey,al,direction);
const l=run(),r=run(allocation(),1);assert.equal(l.status,'VERIFIED');assert.equal(r.status,'VERIFIED');
for(let i=0;i<2;i++){const d=l.domains[i],e=r.domains[i];assert.equal(d.omega,d.individual.duty+d.protective.duty);assert.deepEqual(d.left,e.right);assert.deepEqual(d.right,e.left);assert.equal(d.burden,e.burden);assert.equal(d.burden,g.domains[i].burden);}
assert.deepEqual(run().domains,l.domains);assert.equal(l.domains[0].burden,760);assert.equal(l.domains[1].burden,100);
console.log(JSON.stringify({benchmark:'complementary-roles',name:'conservation-inversion-history',passed:true}));
const change=extra=>allocation({domains:[{...domains[0],...extra},domains[1]]});
for(const [name,z] of [['negative',run(change({individualDuty:-1,protectiveDuty:61}))],['nonconservation',run(change({protectiveDuty:39}))],['fractional',run(change({individualDuty:20.5,protectiveDuty:39.5}))],['wrong unit',run(change({unit:'dollars'}))],['wrong protector',run(change({protector:'other'}))],['wrong prime',run(change({prime:3}))],['duplicate domain',run(allocation({domains:[domains[0],domains[0]]}))],['missing domain',run(allocation({domains:[domains[0]]}))],['same party',run(allocation({individual:'agency'}))],['stale state',run(allocation({governanceDigest:'0'.repeat(64)}))],['wrong time',run(allocation({at:9}))],['wrong scope',run(allocation({scope:'other'}))],['wrong chain',run(allocation({chainId:'other'}))],['rogue signer',run(allocation({},x.privateKey))],['invalid direction',run(allocation(),0)]]){
assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'complementary-roles',name,passed:true}));}
