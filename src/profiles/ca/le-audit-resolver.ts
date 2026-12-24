import type { KeyObject } from "node:crypto";
import { canonicalize, digest } from "./core-contract.js";
import type { ResolveAuthenticatedLE } from "./ca-profile.js";

/** Trust, keys and runtime are operator-supplied dependencies outside the untrusted CA request.
 * The adapter deliberately requires the latest exact record of the separately retained
 * matter/cutoff checkpoint, not an arbitrary older signed record or an asserted verification flag.
 * Historical replay is possible with a separately trusted historical checkpoint.
 */
export interface TrustedLECheckpoint {
  readonly chainId:string;readonly matterId:string;readonly cutoff:string;
  readonly expectedHead:string;readonly length:number;
}
export interface LEAuditRuntimePort {
  reconstruct(trust:{chainId:string;lineageKey:KeyObject;snapshotKey:KeyObject;expectedHead:string}):unknown;
}
type Keys={readonly lineageKey:KeyObject;readonly snapshotKey:KeyObject};
const hex=(x:unknown):x is string=>typeof x==="string"&&/^[a-f0-9]{64}$/.test(x);
const isPublic=(k:KeyObject)=>k.type==="public"&&k.asymmetricKeyType==="ed25519";
const object=(v:unknown):v is Record<string,unknown>=>Boolean(v&&typeof v==="object"&&!Array.isArray(v));
export function createLEAuditResolver(runtime:LEAuditRuntimePort,readTrustedCheckpoint:()=>TrustedLECheckpoint|null,keys:Keys):ResolveAuthenticatedLE {
  if(!isPublic(keys.lineageKey)||!isPublic(keys.snapshotKey))throw new TypeError("Separate trusted public Ed25519 keys required");
  if(keys.lineageKey.equals(keys.snapshotKey))throw new TypeError("Independent lineage and snapshot keys required");
  const trustedKeys={lineageKey:keys.lineageKey,snapshotKey:keys.snapshotKey};
  return ref=>{
    try {
      const initial=readTrustedCheckpoint();
      const a=initial?Object.freeze({...initial}):null;
      if(!a||ref.matterId!==a.matterId||ref.cutoff!==a.cutoff||ref.chainId!==a.chainId||
         !hex(a.expectedHead)||ref.recordDigest!==a.expectedHead||!Number.isSafeInteger(a.length)||a.length<1||a.length>1000)return null;
      const verified=runtime.reconstruct({chainId:a.chainId,expectedHead:a.expectedHead,...trustedKeys});
      if(!object(verified)||verified.status!=="VERIFIED"||!object(verified.history))return null;
      const h=verified.history;
      if(h.version!=="1.0.0"||h.chainId!==a.chainId||h.head!==a.expectedHead||h.length!==a.length||
        !Array.isArray(h.entries)||h.entries.length!==a.length)return null;
      const entry=h.entries.at(-1);
      if(!object(entry)||entry.sequence!==a.length-1||entry.recordDigest!==a.expectedHead||!object(entry.snapshot)||
         !hex(entry.snapshot.digest)||digest(entry.snapshot.value)!==entry.snapshot.digest)return null;
      // A different or unavailable external checkpoint during reconstruction is not
      // permission to act on an earlier observation. The caller must retry.
      const latest=readTrustedCheckpoint();
      if(!latest||latest.chainId!==a.chainId||latest.matterId!==a.matterId||latest.cutoff!==a.cutoff||
         latest.expectedHead!==a.expectedHead||latest.length!==a.length)return null;
      return Object.freeze({chainId:a.chainId,trustedHead:a.expectedHead,recordDigest:a.expectedHead,
        snapshot:JSON.parse(canonicalize(entry.snapshot.value))});
    }catch{return null;}
  };
}
