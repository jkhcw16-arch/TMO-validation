export type ProtectiveDomain={prime:number;unit:string;required:number;available:number;minimum:number;cost:number;weight:number;historicalBurden:number;historicalObligation:number};
export function optimizeProtectiveResources(domains:readonly ProtectiveDomain[],budget:number){
 const reject={status:"INDETERMINATE" as const};
 try{
 if(!Number.isSafeInteger(budget)||budget<0||budget>10000||!domains.length||domains.length>5||new Set(domains.map(d=>d.prime)).size!==domains.length)return reject;
 const ds=[...domains].sort((a,b)=>a.prime-b.prime);
 for(const d of ds){
 if(![2,3,7,11,13].includes(d.prime)||!d.unit.trim()||[d.required,d.available,d.minimum,d.cost,d.weight,d.historicalBurden,d.historicalObligation].some(n=>!Number.isSafeInteger(n)||n<0)||d.cost<1||d.weight<1||d.minimum>d.required||d.required>1000||d.weight>1000000||d.cost>10000)return reject;
 }
 const minimumCost=ds.reduce((s,d)=>s+d.minimum*d.cost,0);
 if(minimumCost>budget||ds.some(d=>d.minimum>d.available))return {status:"INFEASIBLE" as const,minimumCost,budget,domains:ds,dischargeAuthorized:false};
 type State={benefit:number;allocation:number[]};
 let states=new Map<number,State>([[0,{benefit:0,allocation:[]}]]);
 let work=0;
 for(const d of ds){
 const next=new Map<number,State>();
 for(const [spent,s] of states){
 for(let x=d.minimum;x<=Math.min(d.required,d.available,Math.floor((budget-spent)/d.cost));x++){
 if(++work>2000000)return reject;
 const cost=spent+x*d.cost,benefit=s.benefit+x*d.weight;
 const old=next.get(cost);
 if(!old||benefit>old.benefit)next.set(cost,{benefit,allocation:[...s.allocation,x]});
 }
 }
 states=next;
 }
 let best:State|undefined,spent=0;
 for(const [cost,s] of states)if(!best||s.benefit>best.benefit||(s.benefit===best.benefit&&cost<spent)){best=s;spent=cost;}
 if(!best)return reject;
 if(best.allocation.length!==ds.length)return reject;
 const allocation=[];
 for(const [i,d] of ds.entries()){
 const x=best.allocation[i];
 if(x===undefined||!Number.isSafeInteger(x)||x<d.minimum||x>Math.min(d.required,d.available))return reject;
 allocation.push({...d,allocated:x,unmet:d.required-x});
 }
 return {status:"OPTIMAL" as const,budget,spent,weightedUnmet:allocation.reduce((s,d)=>s+d.unmet*d.weight,0),allocation,dischargeAuthorized:false,authorization:"NOT_ESTABLISHED" as const};
 }catch{return reject;}
}
