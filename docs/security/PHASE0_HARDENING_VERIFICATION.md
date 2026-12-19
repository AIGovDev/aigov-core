# Phase 0 completion and security-hardening verification (2026-12-19)

## What Phase 0 is

`docs/security/POST_QUANTUM_MIGRATION_ROADMAP.md` defines Phase 0 as documents and measurement only. Its acceptance:

1. The documents are reviewed and the open decisions in trust layer section 9 are answered. **Met**: section 0 and section 9 answered on 2026-12-19 (PR #635, head `ff3fd556`, not yet merged).
2. A Rust benchmark is added as a separate measurement. **Met**: PR #636 (head `da41fe71`, not yet merged) adds the reproducible Rust and Python benchmarks and results.

Phase 0 is complete in content. It is not complete in state until #635 and #636 are merged, which requires your approval.

## Security-hardening requirements (separate list)

Benchmarks are not hardening. The list below is the hardening set from the implementation brief. Each item is marked with the evidence checked in the code. Status values: **Implemented**, **Partial**, **Not implemented**.

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Purpose-scoped signing keys and trust configuration | **Partial** | New layer: implemented and tested (`crypto_trust.rs`, `crypto_trust.py`, invariant I-4). Legacy key registry: records carry a `purpose` field used for active-key selection (`rust/src/key_registry.rs` around lines 670–883) and execution authorization checks it (`rust/src/execution_authorization.rs:313`). Policy and audit-export verification do not enforce purpose. Legacy trust-file purpose binding is Phase 2. |
| 2 | Domain separation for every security-critical signature type | **Partial** | Implemented: hybrid audit export (`AIGOV-HYBRID-AUDIT-EXPORT-V1`), key operations (`aigov.key_op.v2`), execution authorization (`aigov.execution_authorization.v1`), new trust layer. Not implemented: legacy policy signatures v1–v3 and legacy audit-export signatures v1–v3 sign the bare 64-character digest (`rust/src/policy_signing.rs` `verify_strict(expected.as_bytes(), …)`; `rust/src/audit_export_signing.rs:422`, `:642`). Phase 2 adds v4 domains. |
| 3 | Strict rejection of unsigned artifacts where signatures are required | **Partial** | Production: refused. Startup refuses `AIGOV_POLICY_FILE` and `AIGOV_ALLOW_UNSIGNED_POLICY_FILE` in production and in staging when a signed bundle is configured (`rust/src/aigov_api.rs:136`, `:203`). Staging without a signed bundle: an unsigned policy file is accepted when the operator sets `AIGOV_ALLOW_UNSIGNED_POLICY_FILE=1`, with a warning (`rust/src/aigov_api.rs:171–182`). Removing that path is Phase 6. |
| 4 | Downgrade and cross-purpose signature rejection | **Partial** | New layer and hybrid: implemented and tested. Hybrid requires both signatures; the new layer refuses a classical-only envelope and a signature made under another purpose's domain (vectors `signature_missing`, `signed_under_other_domain`). Legacy artifacts have no purpose binding, so cross-purpose substitution between legacy artifact types is not refused. |
| 5 | Unified cryptographic interfaces reusing existing implementations | **Partial** | Hybrid and trust layer share the strict Ed25519 and ML-DSA-65 helpers in Rust (`hybrid_export_signing.rs`) and Python (`hybrid_export.py`). Legacy modules call the primitives directly. No new primitive was written. |
| 6 | Versioned cryptographic profiles | **Implemented for new artifacts** | Registry (`contracts/crypto-trust/registry.json`), profile `hybrid-v1`, unknown and disallowed profiles refused. Legacy formats are explicitly versioned (v1–v3). |
| 7 | Rust/Python interoperability and canonicalization consistency | **Partial** | Implemented for hybrid envelopes (PR #589) and for the new layer (48 shared vectors, both directions, pinned digest). Legacy canonicalization drift remains, as listed in the threat model T-07: legacy whitespace trim, legacy leap-second handling, and integers in policy bundles and manifests. These are open. |
| 8 | Reproducible Rust and Python benchmarks | **Implemented (measurement only)** | PR #636 (hybrid envelope), PR #637 (trust layer, Python, and vectors), and the PR 1.2 branch (trust layer, Rust). Not a CI gate. |
| 9 | Regression tests for every security invariant | **Partial** | New layer: each invariant I-1 to I-7 has a test or vector in both languages. Legacy invariants rely on the existing suites, which were not extended for domains or purposes. |

## Gaps that block a claim of Phase 0 hardening completeness

- Items 2, 3 and 4 are partial for legacy artifacts. Closing them is Phase 2 (purpose binding, v4 domains) and Phase 6 (unsigned-policy removal). Neither is Phase 0 work, and neither is complete.
- No production path uses the new trust layer. Its security value is not yet realised for any artifact.

## Phase 1 status

Phase 1 acceptance (roadmap, section 2): Rust and Python identical verdicts on every shared vector (**met**, 48 vectors); registry parity test in both languages (**met**); no existing test or golden vector changed (**met for the hybrid and legacy suites**; the hybrid refactor passes unchanged); `cargo test --locked`, `cargo clippy -D warnings` (lib), `cargo fmt --all --check`, the Python smoke list, `make gate`, and `uv lock --check` (see PR reports for the exact results).

Phase 1 is complete only after PRs 1.1 (#637) and 1.2 are merged and CI is green on the merged heads.

## Phase 2 status

Not activated. The Phase 2 preconditions are listed in `docs/reports/crypto-trust-1-2-2026-12-19.md`. No strict-purpose switch and no v4 domain is enabled by this work.

## Evaluation gate

Status: this document makes no code change. It records verification of the claims above against the code at the cited paths. Repository CI on the PR head is the authority for any merge.

## Human approval gate

Status: pending maintainer review. Phase 0 is not complete in state until PRs #635 and #636 are merged, and that merge needs explicit approval.

Reviewer: pending.
