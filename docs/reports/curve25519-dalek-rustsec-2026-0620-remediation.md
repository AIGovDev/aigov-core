# curve25519-dalek RustSec remediation

Date: 2026-11-30
Scope: lockfile-only dependency security update on AIGov Core staging.

## Finding

The staging lockfile pinned `curve25519-dalek 5.0.0` transitively through `ed25519-dalek 3.0.0`. RustSec published advisory `RUSTSEC-2026-0620` on 2026-11-29 for an arithmetic bug in the AVX-512 backend and lists `5.1.0` as patched. The repository's `cargo audit` CI therefore failed on the locked version.

The advisory's affected backend requires AVX-512-specific build configuration; the library's other backends are not affected. The project still updates to the patched release instead of relying on backend configuration assumptions.

## Change

Updated only `rust/Cargo.lock` with Cargo to resolve `curve25519-dalek 5.1.0`. No audit exception, allowlist, or runtime code change was added.

## Validation

- `cargo tree -i curve25519-dalek`: confirms the path `aigov_audit -> ed25519-dalek 3.0.0 -> curve25519-dalek 5.1.0`.
- `cargo test --manifest-path rust/Cargo.toml --locked --lib`: 327 passed, 0 failed.
- `cargo audit`: no vulnerabilities; one existing allowed warning remains for unmaintained `chrono 0.4.45` (`RUSTSEC-2026-0543`).
- Pull request CI is still the authoritative final validation for this branch.

## Limitations

This change updates the checked-in lockfile for the Rust runtime. It does not claim that all dependencies are free of maintenance risk; the existing `chrono` warning remains open and no fixed upgrade was reported by RustSec at validation time.

## Evaluation gate

**Result: passed locally; awaiting final pull request CI.** The lockfile resolves the transitive dependency to the patched release. The locked Rust library test suite passed (327 tests), and `cargo audit` reported no vulnerabilities. The complete CI result on the final pull request head remains authoritative.

## Human approval gate

This change is submitted as an open pull request for review. It has not been merged or deployed. No production service, secret, audit record, or user data was accessed or changed. A maintainer must review and approve the pull request before merging.
