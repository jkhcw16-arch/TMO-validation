# TMO CA profile 0.1.0-rc.3

Constitutional analysis for structural professional review. Recovered original CA source and tests from the pre-rollback backup; recovered the exact synthetic exigent validator, fixtures and test/mutation runners from the saved monorepo ZIP. The `caProfile.validate({core, domain: {resources, bindings}})` validates the graph with the authoritative pinned core envelope. `validateExigentReview({core, domain: {fixture, bindings}})` always abstains on merits; malformed or invariant-breaking cases reject. Historical lower-level functions are retained for research and regression, not an authorization or judicial conclusion.

CA sources, facts, doctrine, authority status and conclusions are analytically distinct. The main wrapper verifies addressability, not the correctness of case citations or substantive law. Domain input is canonical JSON, with omitted optional values (not explicit undefined). For a binding the domain reference must exactly equal a Core evidence reference and name the corresponding assertion ID. Missing bindings hold; mismatched or dangling bindings reject. The recovered specification is historical design material; not every listed module is implemented in this candidate.


## rc.2 fail-closed repair
Malformed authority enums, inactive authority used as unqualified current support, dangling doctrine authority and missing fact qualification now reject. The profile invokes the stricter doctrine/component, precedent, application and conclusion validators. Missing doctrine component registry or authenticated LE handoff remains HOLD. Supporting argument/requirement/merits analysis remains a professional review gate.

The default caProfile has no trusted LE resolver and cannot promote a CA application to review-ready merely from evidence reference strings. Configure createCAProfile(createLEAuditResolver(runtime, readTrustedCheckpoint, keys)) with the authoritative TMO-validation AuditRuntime, independently retained matter/cutoff/head/length and distinct trusted lineage/snapshot Ed25519 public keys outside request input. The resolver accepts only the exact latest anchored record; the authenticated snapshot must match TMO_LE_CA_HANDOFF_V1, Core digest/evaluation/auditRef, matter/cutoff, predicate identity/type/proposition and status. Every proposition must have valid factual qualification and epistemic assessment. The handoff schema is a candidate contract demonstrated with synthetic signed records, not a deployed LE evaluator or independent signer identity proof.

Run the actual SQLite integration test against the authoritative Core: npx vitest run test/ca/ca-le-audit-runtime.test.ts. The package entry is @jamiekinney/tmo-validation/profiles/ca. The authoritative Core is reused directly, not vendored. CA rc.3 is an independently versioned profile; root package version stays 1.0.0.

No result authorizes legal or real-world action. Source/legal authority accuracy still requires professional validation.

## rc.3 checkpoint and review binding
The resolver must return the same independently retained current head and requested record digest. It rereads the external checkpoint after reconstructing the exact signed lineage; a changed or unavailable checkpoint holds the review. This detects a change during reconstruction but is not a cross-store atomic authorization protocol. The merged LE runtime at commit 21541950a183b330275d19c79dddbb106bf5d8c8 is the tested runtime pin. The signed handoff remains synthetic until a production issuer is independently validated.

## Source recovery and licensing
Original CA implementation was recovered from TMO-validation commit bc0ef3b42d2132116367cbbf0943c4419f84cbb2. The prior Core contract snapshot was pinned to b51f420cd5dc21fa1b927d41ed8cb8a5dba9bfb5; this integration uses the authoritative Core directly. Required Core import specifier changes are ESM-only. Existing copyright and license text has been retained; the candidate does not modify signed reference releases.
