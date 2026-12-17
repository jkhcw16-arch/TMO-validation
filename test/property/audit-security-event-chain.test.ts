import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createAuditSecurityEvent, type AuditSecurityEventInput } from "../../src/validation/audit-security-event";
import { verifyAuditSecurityEventChain } from "../../src/validation/audit-security-event-chain";
import { digest } from "../../src/validation/canonical";

const authority = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
function fixture() {
  const genesis: AuditSecurityEventInput = {
    registryId:"synthetic-registry", sequence:0, eventType:"REGISTRY_INITIALIZED",
    timestamp:1000, previousEventDigest:null, previousRevision:null,
    revision:0, previousStateDigest:null, stateDigest:digest("initial"), data:null
  };
  const a=createAuditSecurityEvent(genesis,authority.privateKey);
  const rotation: AuditSecurityEventInput={...genesis,sequence:1,eventType:"KEY_ROTATED",timestamp:2000,
    previousEventDigest:digest(a),previousRevision:0,revision:1,previousStateDigest:genesis.stateDigest,stateDigest:digest("rotated")};
  const b=createAuditSecurityEvent(rotation,authority.privateKey);
  const checkpoint: AuditSecurityEventInput={...rotation,sequence:2,eventType:"CHECKPOINT_ADVANCED",timestamp:3000,
    previousEventDigest:digest(b),previousRevision:1,previousStateDigest:rotation.stateDigest};
  const c=createAuditSecurityEvent(checkpoint,authority.privateKey);
  const trust={registryId:genesis.registryId,authorityPublicKey:authority.publicKey,expectedHead:digest(c),
    expectedSequence:2,expectedRevision:1,expectedStateDigest:rotation.stateDigest,trustedAt:4000};
  return {a,b,c,records:[a,b,c],trust,checkpoint,rotation};
}
describe("Authenticated security event chain",()=>{
  it("verifies continuous lineage with independent revision and sequence",()=>{
    const {records,trust}=fixture();
    expect(verifyAuditSecurityEventChain(records,trust)).toEqual({status:"VERIFIED",head:trust.expectedHead,sequence:2,revision:1,stateDigest:trust.expectedStateDigest,timestamp:3000});
  });
  it("verifies genesis alone",()=>{
    const {a,trust}=fixture();
    expect(verifyAuditSecurityEventChain([a],{...trust,expectedHead:digest(a),expectedSequence:0,expectedRevision:0,expectedStateDigest:a.statement.stateDigest}).status).toBe("VERIFIED");
  });
  it("supports transport and frozen results",()=>{
    const {records,trust}=fixture();const result=verifyAuditSecurityEventChain(JSON.parse(JSON.stringify(records)),trust);
    expect(result.status).toBe("VERIFIED");expect(Object.isFrozen(result)).toBe(true);
  });
  it("rejects empty history",()=>{const {trust}=fixture();expect(verifyAuditSecurityEventChain([],trust).status).toBe("REJECTED");});
  it("rejects truncation",()=>{const {a,b,trust}=fixture();expect(verifyAuditSecurityEventChain([a,b],trust).status).toBe("REJECTED");});
  it("rejects missing intermediate event",()=>{const {a,c,trust}=fixture();expect(verifyAuditSecurityEventChain([a,c],{...trust,expectedSequence:1}).status).toBe("REJECTED");});
  it("rejects reordering",()=>{const {a,b,c,trust}=fixture();expect(verifyAuditSecurityEventChain([b,a,c],trust).status).toBe("REJECTED");});
  it("rejects duplication",()=>{const {a,b,trust}=fixture();expect(verifyAuditSecurityEventChain([a,b,b],trust).status).toBe("REJECTED");});
  it("rejects signed competing fork",()=>{
    const {a,b,checkpoint,trust}=fixture();const fork=createAuditSecurityEvent({...checkpoint,data:"fork"},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,fork],trust).status).toBe("REJECTED");
  });
  it("rejects wrong predecessor even with matching final head",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent({...checkpoint,previousEventDigest:digest(a)},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c)}).status).toBe("REJECTED");
  });
  it("rejects state discontinuity",()=>{
    const {a,b,checkpoint,trust}=fixture();const stateDigest=digest("unrelated");
    const c=createAuditSecurityEvent({...checkpoint,previousStateDigest:stateDigest,stateDigest},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c),expectedStateDigest:stateDigest}).status).toBe("REJECTED");
  });
  it("rejects revision discontinuity",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent({...checkpoint,previousRevision:2,revision:2},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c),expectedRevision:2}).status).toBe("REJECTED");
  });
  it("rejects descending timestamps",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent({...checkpoint,timestamp:1999},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c)}).status).toBe("REJECTED");
  });
  it("permits equal timestamps",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent({...checkpoint,timestamp:2000},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c)}).status).toBe("VERIFIED");
  });
  it("rejects future timestamps",()=>{const {records,trust}=fixture();expect(verifyAuditSecurityEventChain(records,{...trust,trustedAt:2999}).status).toBe("REJECTED");});
  it("rejects mixed authorities",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent(checkpoint,other.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c)}).status).toBe("REJECTED");
  });
  it("rejects cross-registry substitution",()=>{
    const {a,b,checkpoint,trust}=fixture();const c=createAuditSecurityEvent({...checkpoint,registryId:"other"},authority.privateKey);
    expect(verifyAuditSecurityEventChain([a,b,c],{...trust,expectedHead:digest(c)}).status).toBe("REJECTED");
  });
  it("rejects tampered proof",()=>{
    const {a,b,c,trust}=fixture();const bad={...c,proof:{...c.proof,signature:Buffer.alloc(64).toString("base64")}};
    expect(verifyAuditSecurityEventChain([a,b,bad],{...trust,expectedHead:digest(bad)}).status).toBe("REJECTED");
  });
  it("rejects incorrect independent final state or revision",()=>{
    const {records,trust}=fixture();for(const t of [{...trust,expectedRevision:2},{...trust,expectedStateDigest:digest("wrong")}])expect(verifyAuditSecurityEventChain(records,t).status).toBe("REJECTED");
  });
  it("rejects malformed history",()=>{const {trust}=fixture();for(const x of [null,{},42,[null],Array(3)])expect(verifyAuditSecurityEventChain(x,trust).status).toBe("REJECTED");});
  it("rejects oversized history",()=>{const {a,trust}=fixture();expect(verifyAuditSecurityEventChain(Array(1001).fill(a),{...trust,expectedSequence:1000}).status).toBe("REJECTED");});
  it("documents stale trust limitation",()=>{
    const {a,b,trust}=fixture();expect(verifyAuditSecurityEventChain([a,b],{...trust,expectedHead:digest(b),expectedSequence:1}).status).toBe("VERIFIED");
  });
});
