import assert from 'node:assert/strict';
import {boundedGaussianSupport as f} from '../../dist-lib/index.js';
const cases=[['independent',f(5,10,{lower:0,upper:0}),'SUPPORTED'],['uncertain',f(5,10,{lower:0,upper:1}),'INDETERMINATE'],['strong',f(20,10,{lower:0,upper:1}),'SUPPORTED'],['negative',f(-5,10,{lower:0,upper:1}),'INDETERMINATE'],['unknown',f(5,10,undefined),'INDETERMINATE'],['invalid',f(5,10,{lower:.8,upper:.2}),'INDETERMINATE'],['nonfinite',f(Infinity,10,{lower:0,upper:1}),'INDETERMINATE']];
for(const [name,r,expected] of cases){assert.equal(r.status,expected,name);assert.ok(r.lower<=r.upper);console.log(JSON.stringify({benchmark:'native-correlation',name,passed:true,...r}));}
