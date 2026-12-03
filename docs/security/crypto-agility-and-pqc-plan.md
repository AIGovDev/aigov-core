# Cryptographic agility and post-quantum migration plan

Status: **design and implementation of the classical agility layer; no post-quantum algorithm is in production code.**
Scope: the AIGov Core repository, on top of PR #537 (`feat/production-readiness-hardening`).
Not tested: the changes below were compile-checked (`cargo check --lib --locked`, `python -m py_compile`). No test suite was run. See "Verification status".

AIGov is **not** "quantum-safe". Nothing in this document changes that statement.

## 1. What this change adds

Signature records for policy bundles and audit exports gain **version 3**:

| Field | Meaning |
|---|---|
| `kind` | `"ed25519"` (unchanged; the record kind, not the agility label) |
| `payload_version` | `3` |
| `alg` | Signature algorithm. Strict allowlist: `"Ed25519"`. Bound into the signed digest. |
| `kid` | Key identifier: lowercase hex SHA-256 of the raw 32-byte public key (64 chars). Bound into the signed digest. |
| `signer`, `created_at_utc`, `expires_at_utc` | As in version 2; all bound into the digest. |
| `issuer_id` | Export records only; as in version 2. |
| `payload_digest_sha256` | The digest that the signature covers (version 3 digest, see below). |
| `signature` | `{"encoding":"base64","value":...}` |

Digest, version 3 (policy; export adds `document_sha256` and the payload fields as in v2):

```
sha256(canonical_json({
  payload_version: 3, alg, kid,
  policy_digest_sha256, issuer_id, signer, created_at_utc, expires_at_utc
}))
```

Why binding matters: if `alg` or `kid` were outside the digest, an attacker could change them without invalidating the signature (algorithm or key downgrade). Because `payload_version` is also in the digest, a v3 record cannot be relabelled as v2 or v1: the digest would not match.

### Verification of version 3 (strict)

1. `alg` must be in the allowlist (`ALLOWED_SIGNATURE_ALGS`). Anything else is refused.
2. `kid` must match `^[0-9a-f]{64}$`.
3. The digest is recomputed from the record's own fields; mismatch is refused.
4. Expiry is checked at the reference time (see section 3).
5. Revocation is checked for `(issuer_id, kid)` (see section 4).
6. The key is **selected by `kid`**. Exactly one trusted key must match. Other keys of the issuer are never tried. No downgrade, no fallback.

### Legacy formats

Versions 1 and 2 remain verifiable so that existing artifacts keep working. They are verified as before, with one difference: the key is still found by trial among the issuer's keys (they cannot name a key), and a revoked key is refused for them as described in section 4. They are not written any more.

## 2. Trust store

The trust store keeps its existing shape. Two things are added, both optional:

```json
[
  {
    "issuer_id": "acme-security",
    "pubkeys_base64": ["<base64 32-byte Ed25519 public key>", "<next key>"],
    "revoked_keys": [
      {"kid": "<64 lowercase hex>", "revoked_at_utc": "2026-06-01T00:00:00Z"}
    ]
  }
]
```

- The `kid` of a key is always derived from the public key itself (section 1). It is not configured separately, so it cannot disagree with the key.
- Rotation means adding the new public key next to the old one. Both verify while both are listed. Removing the old key is a separate step; a v3 record that names the removed key will then fail with "no trusted key with kid".
- `revoked_keys` lists keys that must not be trusted from a given time.

Python (`python/aigov_py/policy_bundle_signing.py`) and Rust (`rust/src/policy_signing.rs`) parse this format identically. Both refuse a malformed `kid` or timestamp.

## 3. Expiry: live use versus archival verification

- **Live use** (a policy is loaded for enforcement, a customer verifies an export today): the reference time is now. An expired signature is refused.
- **Archival verification** (a historical artifact is checked later, for example after the signer's key was rotated): the reference time is the record's `created_at_utc`. The question is whether the signature was valid when it was made. An old artifact is **not** invalidated only because its signature has since expired.

API:
- Python: `verify_policy_bundle_ed25519(doc, trust=..., as_of=None)`, `verify_audit_export_ed25519_signature(doc, trust=..., as_of=None)`.
- Rust: `verify_policy_signatures_as_of(...)`, `verify_audit_export_ed25519_signature_as_of(...)`. The non-`_as_of` functions use the current time.

Note: the Rust policy path applies expiry only outside `dev` for legacy records, as before. For version 3 it always applies, the same as Python.

## 4. Revocation

A revoked key is recorded with `revoked_at_utc`:
- A signature created **at or after** `revoked_at_utc` is refused.
- A signature created **before** it stays valid for archival verification. Revocation does not silently invalidate history.
- A legacy v1 record has no creation time, so it cannot be placed before a revocation. It is refused for a revoked key.

Open decision for the owner: whether a compromised key should invalidate **all** its signatures, including older ones. This implementation makes that a configuration choice (put `revoked_at_utc` at the earliest time of compromise). It is not automatic.

## 5. Environment source

The Core runtime resolves the environment from `AIGOV_ENVIRONMENT` (then `AIGOV_ENV`) through `rust/src/aigov_environment.rs` and `python/aigov_py/env_resolution.py`. This is already a single source in Core. The dashboard in the separate Compliance Engine repository uses `NODE_ENV` for the same decision. That mismatch is **not in this repository** and is not changed here.

## 6. Private signing keys

Already in PR #537 and unchanged here:
- `--private-key-file` is the preferred input. The file must not be group- or world-readable.
- `--private-key-base64` on the command line is refused unless `--allow-private-key-argv` is given (process list and shell history exposure).

Recommended follow-up, not done here: remove `--private-key-base64` and `--allow-private-key-argv` in a later release, once no runbook uses them. A KMS-backed signer is the target; the file input is the bridge.

## 7. Post-quantum migration plan

### Standards (NIST, finalized 13 August 2024)

- **FIPS 204, ML-DSA** — lattice-based signatures. Primary candidate to replace Ed25519 for bundle and export signatures.
- **FIPS 205, SLH-DSA** — hash-based signatures. Conservative backup, independent of lattice assumptions, with much larger signatures. Candidate for long-lived trust roots (issuer keys) where size matters less than independence.
- **FIPS 203, ML-KEM** — key encapsulation. Relevant only where AIGov itself performs the key exchange. TLS key exchange is controlled by the platform (section 8).

These are NIST recommendations. They become **binding for AIGov only if a contract, a customer, or a regulator requires them** (for example a FIPS-validated module). No such requirement was found in this repository.

### Steps (design only; nothing below is implemented)

1. **Done in this change:** `alg` and `kid` bound into the digest; strict allowlist; kid-based key selection; revocation; archival expiry semantics.
2. **Next:** add `"ML-DSA-65"` (or the chosen parameter set) to the allowlist **only** behind a dedicated implementation with test vectors from a vetted library. Keep `"Ed25519"` verifiable.
3. **Then:** dual-sign period. A record carries two signatures (Ed25519 and ML-DSA) over the same digest; verifiers require both, or one under an explicit policy. Hybrid signatures are a transition tool, not a goal.
4. **Then:** issue new trust entries with ML-DSA keys; retire Ed25519 signing only after the customers' verifiers accept v-next records.
5. **Gate for each step:** an explicit decision by the owner, a documented rollback, and archival verification of a sample of historical artifacts.

Key-size note (to verify against FIPS 204 and the chosen library): ML-DSA public keys and signatures are roughly 1.9 KB and 3.3 KB at the 65 security level, against 32 and 64 bytes for Ed25519. The `kid` derivation (SHA-256 of the public key) is unaffected by key size.

### Hashing and HMAC

SHA-256 (ledger chains, digests, API-key fingerprints) and HMAC-SHA256 (Stripe webhook verification) are **not changed**. Grover's algorithm reduces their preimage security to about 128 bits for SHA-256; this is considered adequate and no migration is planned without a concrete finding.

## 8. Dependencies outside this repository

These decide what the repository can achieve and must be checked by their owners:

- **TLS termination and client key exchange** (Railway, Vercel, Supabase, managed PostgreSQL). Post-quantum hybrid key exchange depends on the platform's TLS stack and version. Not controllable from the application.
- **Key management** (Google Cloud KMS for the checkpoint witness, Vercel KMS if used, Supabase keys). Supported algorithms are a platform fact; ML-DSA availability must be confirmed with the provider before any key is generated there.
- **Cloud storage and object lock** (the enterprise S3 adapter is not in the repository).
- **Production configuration** (`AIGOV_POLICY_TRUST_ED25519_JSON`, `AIGOV_ENVIRONMENT`, key material).
- **Counterparties** that verify exports offline with their own tools. Their verifier must accept v3 records before any signer switches to a new algorithm.

## 9. Findings: status on the PR #537 head

Evidence is a file and line on the branch `feat/pqc-agility-on-537` unless stated otherwise. Confidence: **verified** in code; **declared** in docs or config only; **inferred**; **unknown** from the repository.

| ID | Finding | Status after this change | Evidence | Confidence |
|---|---|---|---|---|
| F1 | Private signing key as a CLI argument | Already mitigated by PR #537; argv is opt-in only | `python/aigov_py/cli.py` (`--private-key-file`, `--allow-private-key-argv`, ~L1795–1999) | verified |
| F2 | Expiry not enforced | Enforced in Python and Rust for v2 and v3; legacy v1 cannot carry expiry | `audit_export_signing.py` (`_verify_v3_export_record`, legacy path), `policy_signing.rs` (`check_not_expired`) | verified |
| F3 | No key identification, rotation, or revocation | Key identification (`kid`) and revocation are added; rotation is by trust-list update; policy-driven rotation (max key age) is **not** enforced in code | `policy_bundle_signing.py` (`select_verify_key_by_kid`, `check_not_revoked`), `policy_signing.rs` | verified (implementation); the 90-day max age is declared only in `trust/key-rotation-policy.json` |
| F5 | Two environment sources | Core: single source (`AIGOV_ENVIRONMENT`). The dashboard `NODE_ENV` mismatch is in the Compliance Engine repository and is **not changed here** | `rust/src/aigov_environment.rs`; compliance-engine `dashboard/lib/auth/mintDashboardAccessToken.ts:63` | verified in both repositories |
| F6 | Local hash chain versus external anchoring | Not changed. PR #537 adds the Ed25519 checkpoint attestation with an external trust anchor; this change does not add a second checkpoint mechanism | `scripts/checkpoint_attestation.py`, `scripts/verify_offline_checkpoint.py` (from PR #537) | verified; the attestation key is one key per (issuer, tenant) with no rotation or revocation yet — open item |
| F8 | RSA dependency in the production build | **Core: not present.** `rust/Cargo.lock` contains no `rsa` package. The Compliance Engine lock contains `rsa 0.9.10` through `sqlx-mysql` (default features); whether it is linked into the binary is unverified | Core `rust/Cargo.lock` (no `rsa`); Compliance Engine `rust/Cargo.toml:32`, lock | verified (Core); unverified (CE binary) |
| F9 | Two API-key generators | Not in Core (Core does not issue keys). Compliance Engine has two generators: UUID v4 (122 random bits) and `thread_rng` (192 bits). **Not changed here.** | Compliance Engine `rust/src/tenant_api_keys.rs:25–26`, `rust/src/tenant_registry.rs:97–101` | verified in CE; out of scope for Core |
| F13 | Stripe webhook HMAC | Present in the Compliance Engine only (not in Core). Constant-time comparison and timestamp tolerance confirmed there. Not changed, as instructed | Compliance Engine `rust/src/stripe_webhook.rs:69–98` | verified in CE |
| — | Export and policy signatures lacked an algorithm and key identifier (agility gap) | Added: v3 with `alg` and `kid` bound into the digest | `audit_export_signing.py`, `policy_bundle_signing.py`, `audit_export_signing.rs`, `policy_signing.rs`, `contracts.rs` | verified (implementation, not tested) |
| — | Legacy trial over all issuer keys | Kept for v1 and v2 only; v3 never tries other keys | as above | verified |

Findings from the earlier audit that **did not hold** on the current code:
- "Core KMS provider (`VercelKMSProvider`) is part of production." It exists only on the research branch under `benchmarks/`; it is not in `origin/main`.
- "Dashboard issues HS256 session tokens in production." In the Compliance Engine on `origin/main`, production does not mint HS256; the earlier audit read an older branch.

## 10. Open items and their blockers

| Item | Blocker |
|---|---|
| Existing tests expect `payload_version == 2` for freshly signed records: `python/tests/test_audit_export_signing.py:103`, `python/tests/test_cli_signing_key_input.py:56` | Tests were not run and not modified, by instruction. They must be updated to `3` before merge. |
| Checkpoint attestation has no rotation or revocation | Would extend PR #537's own code. Needs the owner's decision on the attestation key lifecycle; not duplicated here. |
| Policy-driven maximum key age (`max_active_signing_key_days`) | Declared, not enforced. Needs an operational definition (who rotates, what happens at the limit). |
| Compliance Engine: `NODE_ENV` versus `AIGOV_ENVIRONMENT`, API-key generators, `rsa` via `sqlx-mysql` | Different repository. Needs its own PR. |
| Production values of `AIGOV_POLICY_TRUST_ED25519_JSON`, `AIGOV_ENVIRONMENT`, TLS and `sslmode` | Not in the repository. Requires access to the production configuration. |
| Whether any artifact in production is signed and must be verified offline later | Not determinable from the repository. |
| Customers' or auditors' verifiers accept v3 | Not determinable from the repository. |
| Choice of ML-DSA parameter set and library | Owner decision; needs vetted test vectors. |

## 11. Verification status

- `cargo check --lib --locked` in `rust/`: **passed** (no compilation errors; `Cargo.lock` unchanged).
- `python3 -m py_compile` on the two Python modules: **passed**.
- **Not run:** unit tests, integration tests, `cargo test`, CI workflows, cross-language digest vectors. The v3 digest is designed to mirror between Python and Rust but this has **not been checked** by a test vector. Adding a shared vector test is the first item to do after approval.
- **Known breakages** until the tests above are updated: see section 10.
