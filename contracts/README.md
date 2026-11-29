## AIGov Core contracts (versioned)

This folder contains **machine-readable, versioned contract schemas** for AIGov Core’s governance core.

These schemas are treated as **public, stable interfaces** between:

- the Rust audit service (`aigov_audit`)
- the Python CLI (`aigov`)
- CI/GitHub Actions integrations
- policy GitOps repos
- immutable audit anchoring backends

### Principles

- **Versioned**: new schemas are added as new files (e.g. `*.v2.*`) rather than mutating existing schemas.
- **Deterministic**: canonicalization rules and digest inputs are explicitly constrained by schema.
- **Fail-closed friendly**: schemas are designed to allow strict validation and stable error codes.

### Schemas

- `aigov.policy.v1.schema.json`: signed declarative policy document (Phase 1 baseline)
- `aigov.signature_report.v1.schema.json`: deterministic cryptographic verification output
- `aigov.immutable_anchor.v1.schema.json`: immutable WORM anchor object (e.g. S3 Object Lock)

