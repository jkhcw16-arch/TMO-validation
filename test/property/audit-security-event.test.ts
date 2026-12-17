import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { createAuditSecurityEvent, verifyAuditSecurityEvent, type AuditSecurityEventInput } from "../../src/validation/audit-security-event";
import { digest } from "../../src/validation/canonical";
import { signAudit } from "../../src/validation/signed-audit";

const authority = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");
const genesis: AuditSecurityEventInput = {
  registryId: "synthetic-registry", sequence: 0, eventType: "REGISTRY_INITIALIZED",
  timestamp: 1000, previousEventDigest: null, previousRevision: null,
  revision: 0, previousStateDigest: null, stateDigest: digest("initial"), data: { synthetic: true }
};
function fixture(input: AuditSecurityEventInput = genesis) {
  const event = createAuditSecurityEvent(input, authority.privateKey);
  const trust = { ...input, trustedAt: input.timestamp, authorityPublicKey: authority.publicKey };
  return { event, trust };
}
function transition(eventType: "KEY_ROTATED" | "KEY_REVOKED" | "CHECKPOINT_ADVANCED"): AuditSecurityEventInput {
  const checkpoint = eventType === "CHECKPOINT_ADVANCED";
  return { ...genesis, sequence: 1, eventType, timestamp: 2000,
    previousEventDigest: digest(fixture().event), previousRevision: 0,
    previousStateDigest: genesis.stateDigest, revision: checkpoint ? 0 : 1,
    stateDigest: checkpoint ? genesis.stateDigest : digest("next") };
}
describe("Authenticated security events", () => {
  it("verifies genesis and canonical identities", () => {
    const {event,trust}=fixture();
    const result=verifyAuditSecurityEvent(event,trust);
    if(result.status!=="VERIFIED") throw new Error(result.reason);
    expect(result.eventId).toBe(digest(event.statement));
    expect(result.eventDigest).toBe(digest(event));
  });
  it("verifies rotation",()=>{const {event,trust}=fixture(transition("KEY_ROTATED"));expect(verifyAuditSecurityEvent(event,trust).status).toBe("VERIFIED");});
  it("verifies revocation",()=>{const {event,trust}=fixture(transition("KEY_REVOKED"));expect(verifyAuditSecurityEvent(event,trust).status).toBe("VERIFIED");});
  it("verifies checkpoint without revision change",()=>{const {event,trust}=fixture(transition("CHECKPOINT_ADVANCED"));expect(verifyAuditSecurityEvent(event,trust).status).toBe("VERIFIED");});
  it("rejects invalid genesis revision",()=>{expect(()=>fixture({...genesis,revision:1})).toThrow();});
  it("rejects genesis predecessor",()=>{expect(()=>fixture({...genesis,previousEventDigest:digest("prior")})).toThrow();});
  it("rejects missing predecessor",()=>{expect(()=>fixture({...transition("KEY_ROTATED"),previousEventDigest:null})).toThrow();});
  it("rejects skipped revision",()=>{expect(()=>fixture({...transition("KEY_ROTATED"),revision:2})).toThrow();});
  it("rejects unchanged rotation state",()=>{expect(()=>fixture({...transition("KEY_ROTATED"),stateDigest:genesis.stateDigest})).toThrow();});
  it("rejects unchanged revocation state",()=>{expect(()=>fixture({...transition("KEY_REVOKED"),stateDigest:genesis.stateDigest})).toThrow();});
  it("rejects checkpoint revision change",()=>{expect(()=>fixture({...transition("CHECKPOINT_ADVANCED"),revision:1})).toThrow();});
  it("rejects checkpoint state change",()=>{expect(()=>fixture({...transition("CHECKPOINT_ADVANCED"),stateDigest:digest("wrong")})).toThrow();});
  it("rejects invalid timestamp",()=>{expect(()=>fixture({...genesis,timestamp:-1})).toThrow();});
  it("rejects public signing key",()=>{expect(()=>createAuditSecurityEvent(genesis,authority.publicKey)).toThrow();});
  it("rejects mismatched trust references",()=>{
    const {event,trust}=fixture(transition("KEY_ROTATED"));
    for(const invalid of [{...trust,registryId:"other"},{...trust,sequence:2},{...trust,eventType:"KEY_REVOKED" as const},{...trust,revision:2},{...trust,previousRevision:1},{...trust,previousEventDigest:digest("wrong")},{...trust,previousStateDigest:digest("wrong")},{...trust,stateDigest:digest("wrong")},{...trust,trustedAt:2001}]) expect(verifyAuditSecurityEvent(event,invalid).status).toBe("REJECTED");
  });
  it("rejects substituted authority",()=>{const {event,trust}=fixture();expect(verifyAuditSecurityEvent(event,{...trust,authorityPublicKey:other.publicKey}).status).toBe("REJECTED");});
  it("rejects tampered data",()=>{const {event,trust}=fixture();expect(verifyAuditSecurityEvent({...event,statement:{...event.statement,data:false}},trust).status).toBe("REJECTED");});
  it("rejects substituted proof",()=>{const {event,trust}=fixture();expect(verifyAuditSecurityEvent({...event,proof:signAudit(event.statement,other.privateKey)},trust).status).toBe("REJECTED");});
  it("rejects valid proof over unrelated data",()=>{const {event,trust}=fixture();expect(verifyAuditSecurityEvent({...event,proof:signAudit(null,authority.privateKey)},trust).status).toBe("REJECTED");});
  it("rejects malformed envelopes",()=>{const {trust}=fixture();for(const input of [null,{},[],42])expect(verifyAuditSecurityEvent(input,trust).status).toBe("REJECTED");});
  it("rejects oversized proof",()=>{const {event,trust}=fixture();expect(verifyAuditSecurityEvent({...event,proof:{...event.proof,payload:"A".repeat(1100000)}},trust).status).toBe("REJECTED");});
  it("supports transport and immutable reconstruction",()=>{const {event,trust}=fixture();const result=verifyAuditSecurityEvent(JSON.parse(JSON.stringify(event)),trust);if(result.status!=="VERIFIED")throw new Error(result.reason);expect(Object.isFrozen(result.statement.data)).toBe(true);expect(Object.isFrozen(result)).toBe(true);});
  it("detaches caller data",()=>{const data={nested:{value:1}};const {event}=fixture({...genesis,data});data.nested.value=2;expect(event.statement.data).toEqual({nested:{value:1}});});
  it("documents that event authentication alone does not prove execution",()=>{const {event,trust}=fixture(transition("KEY_REVOKED"));expect(verifyAuditSecurityEvent(event,trust).status).toBe("VERIFIED");expect(verifyAuditSecurityEvent(event,trust).status).toBe("VERIFIED");});
});
