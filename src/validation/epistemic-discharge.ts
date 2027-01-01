import type { KeyObject } from "node:crypto";
import { digest } from "./canonical.js";
import { authenticateAuditPayload } from "./signed-audit.js";
import type { EpistemicObligation } from "./epistemic-obligations.js";
export function verifyEpistemicDischarge(obligation: EpistemicObligation, at: number, evidence: unknown, approval: unknown, verifier: KeyObject, authority: KeyObject) {
  const reject = {status:"INDETERMINATE" as const};
  try {
    if (!Number.isFinite(at) || !Number.isFinite(obligation.openedAt) || !Number.isFinite(obligation.lastObservedAt) || obligation.openedAt>obligation.lastObservedAt || obligation.lastObservedAt>at || obligation.id!==digest({scope:obligation.scope,requirement:obligation.requirement})) return reject;
    if (verifier.export({type:"spki",format:"der"}).equals(authority.export({type:"spki",format:"der"}))) return reject;
    const e=authenticateAuditPayload(evidence,verifier)?.payload as Record<string,unknown> | undefined;
    const a=authenticateAuditPayload(approval,authority)?.payload as Record<string,unknown> | undefined;
    const binding=digest(obligation);
    if (e?.kind!=="epistemic-resolution-v1" || e.obligationDigest!==binding || e.verified!==true || typeof e.proofDigest!=="string" || !/^[a-f0-9]{64}$/.test(e.proofDigest) || typeof e.at!=="number" || !Number.isFinite(e.at) || e.at<obligation.lastObservedAt || e.at>at) return reject;
    if (a?.kind!=="epistemic-discharge-v1" || a.obligationDigest!==binding || a.evidenceDigest!==digest(evidence) || a.approved!==true || typeof a.at!=="number" || !Number.isFinite(a.at) || a.at<e.at || a.at>at) return reject;
    return {status:"RESOLUTION_ATTESTED" as const,obligation,verifiedAt:e.at,approvedAt:a.at,evidenceDigest:digest(evidence),approvalDigest:digest(approval)};
  } catch { return reject; }
}
