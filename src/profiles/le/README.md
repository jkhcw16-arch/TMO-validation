# LE proof and guard boundary
The original LE 1.0.0 guard APIs discharge **supplied** obligation rows. Their
structural agreement is not evidence authentication and must not be used as a
factual finding or action authorization.

The separate `TMO_LE_BOUND_REVIEW_V1` candidate (`qualifyLEReview`,
`verifyLEBoundReview`) derives all 19 obligation statuses for eight guards.
It accepts only the explicit, narrow observation schema documented in the types.
No arbitrary document/NLP interpretation, legal authority determination or
real-world identity verification is implemented.

Trust is an independent input: pinned signed policy, human review and audit
receipts; distinct Ed25519 roles; an independently managed source registry
containing origin IDs; current expected signed-envelope digests and a pinned key/origin registry digest. Callers must
obtain those pins and registry outside the submitted data path and enforce
freshness. A self-provisioned key registry is not independent trust. The SDK
does not provide a durable external checkpoint or prove independent custody.

The policy names purpose, actor, role, action, scope, cutoff validity, factor
classification and relevance. Substantive evidence is a signed receipt binding
matter, proposition, factor, observed/captured time and raw-byte SHA-256 to
canonical UTF-8 `TMO_LE_OBSERVED_FACT_V1` bytes. The evaluator parses those
bytes and recomputes the value digest, validates exact context and requires at
least two distinct configured origins per factor. Handling provenance does
not count toward qualification. Source conflicts reject, missing/late or
insufficient support holds; protected traits, prohibited proxies, guilt,
dangerousness and enforcement requests are rejected.

The signed review audit receipt binds the request, policy, human review and
complete sorted evidence-envelope digest set plus the exact registry digest. The result retains support
references and proof/guard rows, hashes the complete review result and always
sets `authorization: NOT_AUTHORIZED`. REVIEW means eligibility for human
review under the configured narrow policy only. A true `verifyLEBoundReview`
means exact semantic replay of the submitted result, including HOLD or
REJECT, not that it is REVIEW-ready.

This candidate neither modifies historical signed releases nor produces a
CA handoff. An integrated durable signed ED→LE→CA workflow is a separate gate.

## Context-bound proof redemption V2

The separate `TMO_LE_CONTEXT_BOUND_PROOF_V2` contract binds the canonical
SHA-256 of the full input (including evidence array order and actual raw
bytes), request, independently authenticated actor/key and grant, exact
matter/proposition/purpose/role/action/scope, every evidence receipt ID,
source, factor, artifact and envelope digest, pinned policy version and
digest, LE profile 1.0.0, proof schema 2.0.0, and complete recomputed guard
and obligation rows (8 guards, 19 obligations). The signed actor proof also
binds the authenticated lineage's current checkpoint chain/length/head.
Issuance cannot predate cutoff or exceed trusted now; expiry is exclusive,
within policy and grant validity and the operator's configured lifetime
(up to one day). A 128–256-bit hex replay identifier is mandatory.

`deriveLEProofContext` only prepares a context. The independent audit authority
must derive and attest that same context digest in a separately signed
`leProofCheckpointSnapshot` lineage entry, then publish its checkpoint
through the external authority. The actor signs an exact
`LEContextBoundProof` envelope using their distinct Ed25519 key. Neither
key possession nor a supplied grant is a real-world identity check:
the host must provision current actor grants and a policy-version-to-
signed-envelope digest mapping independently of the submitted proof.
Existing V1 policy bytes and historical signed SHACL releases are unchanged.

`consumeLEContextProof` independently derives all obligations from original
authenticated observations and current pinned trust, checks the actor proof,
reconstructs lineage using public lineage and snapshot keys, matches the
current external checkpoint before and after verification, and atomically
claims the actor/replay ID using a durable externally controlled replay store
(CheckpointStore CAS, separate from restorable local history). A changed
checkpoint, grant, expired clock, lost acknowledgement, missing authority,
corruption, replay or mismatched obligation yields HOLD/REJECTED. Once claimed,
an uncertain redemption is not retried or cleared. Independent external
custody and live identity/clock integration are deployment responsibilities;
there is no distributed transaction across checkpoint and replay stores.
The method returns `CONSUMED_FOR_REVIEW` only when all conditions agree and
always returns `authorization: NOT_AUTHORIZED`. It neither permits operational
execution nor replaces the professional workspace's separately signed receipt
requirements. Existing V1 and structural APIs remain distinct.

The confirmed security-branch cross-guard failure substitution and indexed
proof-row traversal patches are reconciled with the newer main branch's
proxy/subclass rejection and explicit enforcement prohibition. Failure codes
must correspond to their guard; the V2 proof additionally compares every
obligation row against independent input-based recomputation.
