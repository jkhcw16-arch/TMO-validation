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
