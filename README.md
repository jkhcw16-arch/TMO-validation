# TMO — Truth Metric Ontology

TMO is a technology framework for structured validation, auditability, evidence representation and governance state transitions. Its design separates the core representation of information from domain-specific interpretation and professional review.

This repository contains validation primitives and supporting research artifacts. It is under active development, not a certified production decision system.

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
