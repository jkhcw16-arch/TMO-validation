# TMO — Truth Metric Ontology

TMO is a technology framework for structured validation, auditability, evidence representation and governance state transitions. Its design separates the core representation of information from domain-specific interpretation and professional review.

This repository contains validation primitives and supporting research artifacts. It is under active development, not a certified production decision system.

## Intended purpose

TMO is intended to serve as an intermediate validation and information-governance layer between incoming information and professional interpretation. It aims to organize assertions, evidence, relationships and temporal context into traceable representations that support informed human review.

The intended workflow is to capture information, validate its structure, retain provenance and uncertainty, evaluate applicable constraints, and present results through professional profiles and dashboards. The core is intended to distinguish valid, invalid, indeterminate and unknown representations; the current core contract implements the first three statuses, with unknown information represented through uncertainty and limitations.

## Goals

- Preserve traceability from source information to derived representations and reviewable outputs.
- Make evidence limitations, conflicting assertions and missing information explicit.
- Support reproducible validation and authenticated audit round trips.
- Research evidence weighting, temporal relationships, equality and equivalence, and governance constraints through the Cognitive Geometry and Temporal Lattice models.
- Provide a modular professional library and dashboards that support human interpretation without replacing independent judgment.
- Establish measurable conformance, security and reliability criteria before expanding access.

## Projected deployment

The planned deployment is phased and conditional on verification rather than a fixed calendar date.

| Phase | Projected deliverable | Release gate |
| --- | --- | --- |
| 1 — Foundation | Versioned ontology, validation primitives and audit utilities | Regression, package and integrity checks |
| 2 — Integration | Core-to-validation workflow and authenticated audit round trip using synthetic data | End-to-end reconstruction, tamper rejection and uncertainty preservation |
| 3 — Private staging | TMO Validation interface and Cognitive Geometry simulator on a planned Cloudflare deployment | Access controls, independent trust anchors, resource limits and recovery testing |
| 4 — Controlled pilot | Professional library, review dashboards and limited evaluation workflows | Independent domain, privacy, security and governance review |
| 5 — Commercial availability | Subscription-based validation access and separately scoped simulator access | Operational acceptance, billing verification, monitoring and support readiness |

Cloudflare is the planned hosting platform. Polar is a prospective payment provider; payment integration and production activation are not represented as complete. Deployment dates will be established after the preceding release gates are satisfied.

The intended access model includes an introductory allocation of 10 free workflow runs and planned monthly subscriptions. Commercial terms and operational limits remain subject to final release decisions.

## Project resources

- [TMO Validation website](https://jkhcw16-arch.github.io/TMO-validation/)
- [Truth Metric Ontology](https://jkhcw16-arch.github.io/truth-metric/Truth_Metric_Ontology.owl)
- [Versioned TMO-LE research release](https://github.com/jkhcw16-arch/TMO-LE-ED-CA/releases/tag/v0.1.0)
- [Integration notes](INTEGRATION.md)

## Architecture and scope

- Core contracts represent assertions, evidence references, limitations and validation status.
- Validation primitives cover structural invariants, prime encoding, geometry and rotations.
- Integrity utilities provide canonical serialization, SHA-256 digests, immutable snapshots, signed audit records and lineage verification.
- Checkpoint utilities support transactional persistence and comparison against a trusted anchor.
- Ontology and SHACL artifacts describe machine-checkable constraints. Conformance is not proof of factual truth.

Evidence weighting, temporal lattice modeling and governance transitions are broader research objectives; this repository does not establish that every proposed mathematical or cognitive property is validated.

## Development

Use Node.js 24 and npm.

```sh
npm ci
npm run build
npm run ci
npm run test:property
npm pack --dry-run
```

The TypeScript package is named `@jamiekinney/tmo-validation`. Its package manifest is private; registry availability is not implied.

## Verification status

The snapshot hardening milestone was verified in [CI run 77](https://github.com/jkhcw16-arch/TMO-validation/actions/runs/49951243462): 191 regression tests, including 182 property-directory tests and 35 snapshot tests, passed. Installed-package smoke tests and CodeQL checks also passed. These counts refer to that specific run, not a guarantee for future revisions.

## Security and limitations

Digest consistency is distinct from authenticity. Signatures require independently trusted keys, and checkpoint verification requires a trustworthy external anchor. Runtime freezing is distinct from serialized content integrity. Resource exhaustion limits, production trust infrastructure and complete end-to-end integration remain outstanding.

Validation results do not establish legal compliance, factual accuracy, or authorization to act. Domain-specific research artifacts require independent review and must not substitute for professional judgment.

## License

See [LICENSE](LICENSE).

### Authoritative Core output contract

The Core output/digest contract version is **1.0.0**, independently of the
npm package's release-candidate version. Supported ESM and TypeScript imports:

```ts
import {
  CORE_OUTPUT_CONTRACT, CORE_OUTPUT_VERSION,
  CoreOutputStatus, asCoreEvaluationId, asCoreAuditRef,
  attachCoreDigest, verifyCoreDigest, validateCoreBoundary,
  type CoreOutputEnvelope, type UnsignedCoreEnvelope
} from "@jamiekinney/tmo-validation/core";
```

The root package and `@jamiekinney/tmo-validation/core/contract` are aliases
for the same authoritative contract exports. Existing CA and ED re-exports
remain compatible; no copied schema or alternate implementation is introduced.
Internal `dist-lib` paths are not a supported package interface. Digest and
boundary verification establish structural integrity, not signature identity,
factual truth or authorization. Package publication remains disabled.
