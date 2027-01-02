import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {signAudit,digest,appendAudit,replayDynamicGovernance} from '../../dist-lib/index.js';
const [a,v,k,x]=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
const event=(kind,at,quantity,extra={},key=kind==='requirement'?a.privateKey:v.privateKey)=>({kind,at,attestation:signAudit({kind,at,quantity,scope:'m',chainId:'g',prime:2,unit:'hours',responsible:'agency',...(kind==='delivery'?{deliveryId:'d'+at}:{}),...extra},key)});
const chain=events=>{const rs=[];for(const e of events)rs.push(appendAudit('g',rs.length,rs.at(-1)??null,e,k.privateKey));return rs;};
const replay=(rs,head=digest(rs.at(-1)),authority=a.publicKey)=>replayDynamicGovernance(rs,'g',head,'m',10,k.publicKey,authority,v.publicKey);
const run=es=>replay(chain(es));
const start=event('requirement',0,100), growth=event('requirement',3,150);
for(const [name,es,burden,residual] of [
 ['early',[start,event('delivery',1,100),growth,event('delivery',4,50)],150,0],
 ['late',[start,growth,event('delivery',8,150)],1050,0],
 ['partial',[start,growth,event('delivery',7,100)],1050,50],
 ['none',[start,growth],1350,150]]){
 const z=run(es);assert.equal(z.status,'VERIFIED');const s=z.domains[0];assert.equal(s.burden,burden);assert.equal(s.residual,residual);assert.equal(s.required,s.delivered+s.residual);console.log(JSON.stringify({benchmark:'dynamic-governance',name,burden:s.burden,residual:s.residual,passed:true}));
}
const multi=run([start,event('requirement',1,20,{prime:7,unit:'visits'}),growth]);assert.equal(multi.status,'VERIFIED');assert.equal(multi.domains.length,2);assert.equal(multi.domains[1].burden,180);console.log(JSON.stringify({benchmark:'dynamic-governance',name:'separate domains',passed:true}));
const d=event('delivery',4,20), rs=chain([start,growth,d]);
for(const [name,z] of [['reduction',run([start,event('requirement',3,50)])],['reassignment',run([start,event('requirement',3,150,{responsible:'other'})])],['wrong unit',run([start,event('delivery',4,20,{unit:'dollars'})])],['invalid prime',run([event('requirement',0,100,{prime:5})])],['excess',run([start,event('delivery',4,101)])],['duplicate',run([start,d,d])],['duplicate id',run([start,d,event('delivery',5,20,{deliveryId:'d4'})])],['future',run([start,event('delivery',11,20)])],['retroactive',run([start,growth,event('delivery',2,20)])],['rogue',run([start,event('delivery',4,20,{},x.privateKey)])],['cross scope',run([start,event('delivery',4,20,{scope:'other'})])],['cross chain',run([start,event('delivery',4,20,{chainId:'other'})])],['truncated',replay(rs.slice(0,-1),digest(rs.at(-1)))],['tampered',replay([{...rs[0],payload:'{}'},...rs.slice(1)],digest(rs.at(-1)))],['shared key',replay(rs,digest(rs.at(-1)),k.publicKey)]]){
 assert.equal(z.status,'INDETERMINATE',name);console.log(JSON.stringify({benchmark:'dynamic-governance',name,passed:true}));
}
