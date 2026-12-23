# Hybrid-v1 governance policy bundles in the runtime loader (2026-12-21)

## Scope

Phase 2: governance policy trust. The runtime loader now verifies bundles through one entry point with an operator-selected profile.

- `AIGOV_POLICY_PROFILE`: `classical` (default, current behaviour) or `hybrid-v1`. An unknown value refuses startup.
- `hybrid-v1`: at least one `hybrid-v1` record must verify. Its trust-layer envelope (`aigov.signed.v2`, purpose `policy_bundle`) must name the bundle's issuer and the record's signer, match the bundle digest, and pass the trust layer, which requires both signatures and judges key validity at the verifier's clock. Classical records do not count under this profile.
- `AIGOV_TRUST_LAYER_FILE`: the operator-controlled trust-layer trust file (separate from the classical trust file).
- Both loaders (bundle file and bundle directory) call `verify_bundle_for_deployment`. No loader keeps its own verification path.
- The classical verifier skips `hybrid-v1` records, so a bundle with both kinds verifies under the classical profile on its classical records alone.
- Python reference `aigov_py.policy_hybrid` (`add_hybrid_record` is the explicit migration step; `verify_hybrid_policy` mirrors the Rust verifier).

### Security findings closed in this change

- An envelope made for another purpose (for example `audit_export`) that the trust file scoped to the same key could have authorized a policy bundle. Found by the cross-purpose test and fixed: a hybrid record must carry the `policy_bundle` purpose.
- Key validity for a runtime bundle is judged at the verifier's clock (the key-time change), so a signer-claimed creation time cannot place a revoked or expired key back in its window.

## Tests

- `rust/tests/policy_hybrid_profile.rs` (16): acceptance; classical-only refused (downgrade); altered document (digest); missing envelope; missing ML-DSA-65 signature; cross-purpose substitution; envelope from another issuer; revoked key; expired key; not-yet-active key; key not scoped to `policy_bundle`; the hybrid profile refuses to run without its trust roots.
- `python/tests/test_policy_hybrid_interop.py` (5): Python-signed bundle verifies in Rust; Rust-signed record verifies in Python; tampered bundle refused by Rust; classical-only refused by both; revoked signer refused by both.
- Existing staging and unsigned-policy tests remain green.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.

- `cargo test --locked`: 616 passed, 0 failed, 47 ignored (PostgreSQL-gated).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- Interop tests with both Rust helpers built from this tree: pass (5 hybrid, 68 trust-layer reference).

## Remaining limitations

- Historical verification of a bundle uses a trusted anchored time; wiring that to the PostgreSQL revision anchor is the next PR. The runtime path uses the verifier's clock.
- Tenant isolation for trust roots is per deployment (one trust-layer file per process). A per-tenant trust registry is not implemented.
- Key rotation is expressed by key windows in the trust file. Operational rotation tooling is not implemented.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
