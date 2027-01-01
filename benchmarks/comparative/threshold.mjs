import {validateThreshold} from '../../dist-lib/index.js';
import {writeFileSync} from 'node:fs';
import {performance} from 'node:perf_hooks';
const cases=Array.from({length:1000},(_,i)=>{const measure=i%7,threshold=i%5,edge=i%2;return {measure,threshold,edge,expected:edge===(measure<threshold?1:0)}});
const start=performance.now();const outcomes=cases.map(c=>validateThreshold(c.measure,c.threshold,c.edge).status==='VALID');
if(outcomes.some((v,i)=>v!==cases[i].expected))throw Error('TMO mismatch');
console.log(JSON.stringify({engine:'TMO',cases:cases.length,correct:cases.length,ms:performance.now()-start}));
writeFileSync(process.argv[2],JSON.stringify(cases));
