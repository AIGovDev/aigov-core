# Phase 4, step 1: hybrid-signed authorizations, human approvals and revocations (2026-12-23)

## Scope

Phase 4 brings authorizations and human approvals onto the Cryptographic Trust Layer. The existing Ed25519 authorization path
(`execution_authorization.rs`) is unchanged for compatibility. This step adds three hybrid-signed artifacts, each a trust-layer
envelope (Ed25519 and ML-DSA-65 both required) under its own purpose:

- `human_approval` (domain `aigov.human_approval.v1`): an approver, scoped to a tenant, approves one tool call with one argument binding.
- `execution_authorization` (domain `aigov.execution_authorization.v2`, an existing registry purpose): Core accepts one call, linked to an approval.
- `authorization_revocation` (domain `aigov.authorization_revocation.v1`): a tenant-scoped list of authorization ids, effective from a time.

- `contracts/crypto-trust/registry.json`, `rust/src/crypto_trust.rs`, `python/aigov_py/crypto_trust.py`: the two new purposes (the three copies agree; parity tests pass).
- `rust/src/authorization_hybrid.rs`: builders, signers (refuse an artifact their key does not cover for its tenant), and verifiers.
- `rust/tests/authorization_hybrid.rs`: 15 tests.

## Verification order (fail closed)

Purpose and schema; the hybrid signature with the key valid at the verifier's key time; the signing key's tenant scope; the binding to the
requested action (tenant, tool, argument digest, executor audience); expiry and not-yet-valid; revocation; replay (an id the caller says is
consumed); the linked approval (which must verify, match this call, be live, and not expire before the authorization); and that the
authorization does not outlive its approval. The verifier passes its own clock as `now` and the instant a key must have been valid at as
`key_time`.

## Attacks and failures tested (each has a test)

- Expired authorization; not-yet-valid authorization.
- Substitution of the tool, the argument digest, the executor audience, and the tenant (cross-tenant).
- Revoked authorization; a revocation not yet effective revokes nothing; a revocation for another tenant is refused.
- Replay of a consumed authorization id.
- Approval for other arguments, expired approval, approval naming a different id, authorization outliving its approval.
- Purpose separation both ways: the approver key cannot sign an authorization; an approval presented as an authorization is refused.
- Tenant scope: a key scoped to t2 cannot issue for t1; an approval for t2 signed by a t1 key is refused by the verifier (raw envelope) and by the signer.
- Tampered payload; stripped ML-DSA-65 signature (classical-only).
- A key revoked after issuance: an authorization judged at its key time stays valid; judged now it is refused (`key_revoked`).
- The argument binding is canonical (key order does not change it).

## What this step does not do (stated plainly)

- **Not yet integrated into the enforcement path.** The PostgreSQL append path (`pg_ledger::append_stamped`) does not verify these artifacts at commit time, and
  replay is not yet enforced by a consumption record. That is the next Phase 4 step, with its own tests against PostgreSQL.
- **Replay protection is the caller's responsibility here.** The verifier reports `authorization_replayed` for ids the caller supplies as consumed.
- **Revocation is evaluated against revocation artifacts the caller holds.** Distribution and freshness of revocations are not solved here.
- **No Python reference parity or shared vectors yet** for these artifacts (next Phase 4 step).
- The existing Ed25519 authorization path is not migrated; it stays as it was.

## Test results

- `cargo test --locked`: 824 passed, 0 failed, 61 ignored (the 15 new tests included).
- Python trust-layer parity (`test_crypto_trust_reference.py`, with the two new purposes): 68 passed.
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass. `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
