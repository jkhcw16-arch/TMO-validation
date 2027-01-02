import type {KeyObject} from "node:crypto";
import {authenticateAuditPayload} from "./signed-audit.js";
import {SqliteOptimizationHistory} from "./epistemic-optimization-store.js";
type Trust=Parameters<SqliteOptimizationHistory["restore"]>[0];
export function recoverOptimizationCheckpoint(store:SqliteOptimizationHistory,trust:Trust,checkpoint:unknown,checkpointKey:KeyObject,minimumSequence:number,expectedCheckpointHead:string){
 const reject={status:"INDETERMINATE" as const};
 try{
 const keys=[checkpointKey,trust.logKey,...Object.values(trust.keys)];
 if(keys.length!==10||keys.some(k=>k.type!=="public"||k.asymmetricKeyType!=="ed25519")||new Set(keys.map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==10)return reject;
 if(!Number.isSafeInteger(minimumSequence)||minimumSequence<1||!Number.isSafeInteger(trust.at)||!/^[a-f0-9]{64}$/.test(expectedCheckpointHead))return reject;
 const p=authenticateAuditPayload(checkpoint,checkpointKey)?.payload as Record<string,unknown>|undefined;
 if(!p||p.kind!=="optimization-checkpoint-v1"||p.chainId!==trust.chainId||p.scope!==trust.scope||p.head!==expectedCheckpointHead||typeof p.sequence!=="number"||!Number.isSafeInteger(p.sequence)||p.sequence<minimumSequence||typeof p.at!=="number"||!Number.isSafeInteger(p.at)||p.at>trust.at)return reject;
 const z=store.restore({...trust,at:p.at},expectedCheckpointHead);
 if(z.status!=="VERIFIED"||z.history.length!==p.sequence||z.history.at(-1)!.at>p.at)return reject;
 return {...z,checkpointSequence:p.sequence,checkpointAt:p.at,dischargeAuthorized:false as const};
 }catch{return reject;}
}
