import assert from 'node:assert/strict';
import {optimizeProtectiveResources as opt} from '../../dist-lib/index.js';
const primes=[2,3,7,11,13];
const ds=primes.map((prime,i)=>({prime,unit:'units',required:3+i%2,available:3,minimum:0,cost:1+i%3,weight:5-i,historicalBurden:100+i,historicalObligation:10+i}));
function oracle(d,b,i=0){if(i===d.length)return 0;let best=-Infinity;const a=d[i];for(let x=a.minimum;x<=Math.min(a.required,a.available,Math.floor(b/a.cost));x++)best=Math.max(best,x*a.weight+oracle(d,b-x*a.cost,i+1));return best;}
function greedy(d,b,sort){let benefit=0;for(const a of [...d].sort(sort)){const x=Math.min(a.required,a.available,Math.floor(b/a.cost));b-=x*a.cost;benefit+=x*a.weight;}return benefit;}
let cases=0,optimal=0,cheap=0,risk=0,equal=0;
for(let seed=0;seed<100;seed++){const d=ds.map((a,i)=>({...a,cost:1+(seed+i*3)%5,weight:1+(seed*7+i*3)%9,available:(seed+i)%4}));for(let b=0;b<=20;b++){const z=opt(d,b);assert.equal(z.status,'OPTIMAL');const benefit=z.allocation.reduce((s,a)=>s+a.allocated*a.weight,0);assert.equal(benefit,oracle(d,b));assert.ok(z.spent<=b);assert.equal(z.dischargeAuthorized,false);for(const a of z.allocation){assert.equal(a.historicalBurden,d.find(x=>x.prime===a.prime).historicalBurden);assert.equal(a.historicalObligation,d.find(x=>x.prime===a.prime).historicalObligation);}const c=greedy(d,b,(a,b)=>a.cost-b.cost),r=greedy(d,b,(a,b)=>b.weight-a.weight),e=d.reduce((s,a)=>s+Math.min(a.required,a.available,Math.floor(b/d.length/a.cost))*a.weight,0);assert.ok(benefit>=Math.max(c,r,e));cases++;optimal+=benefit;cheap+=c;risk+=r;equal+=e;}}
assert.equal(opt([{...ds[0],minimum:2}],1).status,'INFEASIBLE');
assert.equal(opt([{...ds[0],minimum:2,available:1}],100).status,'INFEASIBLE');
assert.equal(opt([{...ds[0],minimum:2}],100).allocation[0].allocated,3);
for(const [d,b] of [[ds,-1],[ds,10001],[[],10],[[ds[0],ds[0]],10],[[{...ds[0],cost:0}],10],[[{...ds[0],prime:5}],10],[[{...ds[0],weight:-1}],10],[[{...ds[0],required:1.5}],10]])assert.equal(opt(d,b).status,'INDETERMINATE');
console.log(JSON.stringify({benchmark:'protective-optimization',cases,optimal,cheap,risk,equal,oracleAgreement:cases,additionalChecks:11,passed:true}));
