# Key validity judged at the verifier's clock for runtime use (2026-12-21)

## Scope

Phase 2: trusted temporal handling. The envelope's `created_at_utc` is signer-supplied. Before this change, the key window (active_from, active_until, revoked_at) was judged at the creation time alone, so a signer could claim a time when a key was valid and have the claim accepted.

- `verify_envelope(..., key_time=...)` in Python and `verify_envelope_with_key_time(...)` in Rust. When a key time is supplied, the key window is judged at that time. Otherwise it is judged at the creation time, as before, so existing callers and every existing vector are unchanged.
- Runtime verifiers supply their own clock. Historical verification will supply a trusted anchored time, never the claimed creation time (wiring to the PostgreSQL anchor is a later PR).
- Shared vectors gain an optional `key_time` field. Two runtime-mode vectors were added: a key that the signer's claimed time places before activation is valid now, and a key revoked after the claimed creation time is refused now.
- The format document (section 5, step 8) states the rule.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the pull-request head is the authority for merge.

- Shared vectors: 50 cases. Rust and Python return the same verdict on every case, including the two new runtime-mode cases.
- Interop: 121 Python trust and interop tests pass with the Rust helper, including the runtime-mode cases through the CLI.
- `cargo test --locked`: 600 passed, 0 failed, 47 ignored (PostgreSQL-gated).
- `cargo clippy --locked --lib -- -D warnings`, `cargo fmt --check`, Ruff check and format on the changed Python files: pass.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
