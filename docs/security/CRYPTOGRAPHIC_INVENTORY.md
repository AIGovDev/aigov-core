# Cryptographic inventory

Status: **audit snapshot**. Source: `origin/staging` at `695a0482cfe92925c1eb694d30308818fcda72aa` (2026-12-18). Every line reference below is from that commit. Labels used throughout:

- **[IMPLEMENTED]**: code exists and is exercised by tests in this repository.
- **[VERIFIED]**: a finding confirmed by reading the code, by a test, or by an experiment described in the referenced report.
- **[PROPOSED]**: not in the code; described in the companion design documents.
- **[EXTERNAL]**: depends on a service, library release, or operator procedure outside this repository.

This document is an inventory and an audit of what exists. It does not claim post-quantum security for the product. The only post-quantum primitive in the tree is ML-DSA-65 in the opt-in hybrid audit-export envelope (section 2.2).

## 1. Dependencies that provide cryptography

| Component | Rust (`rust/Cargo.lock`) | Python (`python/uv.lock`) | Use |
|---|---|---|---|
| Ed25519 | `ed25519-dalek` 3.0.0 (`verify_strict` on verification) | `PyNaCl` 1.6.2 (libsodium) | Signatures for policy bundles, audit exports, key-registry operations, authorizations, reconciliation, fencing tokens |
| ML-DSA-65 (FIPS 204) | `aws-lc-rs` 1.19.0 (`=1.19.0` pin in `rust/Cargo.toml`), `aws-lc-sys` 0.47.0 | `cryptography` 51.0.1 (optional `pqc` extra, `>=47,<52`) | Hybrid audit-export envelope only |
| SHA-256 | `sha2` 0.11.3 | `hashlib` | Ledger chain, digests, key identifiers, fingerprints |
| RS256 (JWT) | `jsonwebtoken` 12.0.0 with `aws_lc_rs` | not used | OIDC and JWKS verification |
| TLS client | `reqwest` 0.12.28 (`rustls-tls` and default features), `native-tls` 0.2.18 and `openssl` 0.10.82 in the lock, `rustls` 0.23.46 with `ring` 0.17.14 (sqlx) | `requests` | Outbound HTTPS and database TLS |
| Sigstore (keyless) | not used | `sigstore` 4.6.0 (`sigstore_verify.py`) | Release provenance verification |
| RFC 3161 timestamps | shells out to the `openssl` CLI (`rust/src/rfc3161.rs`) | `rfc3161.py` | Signing-time evidence |
| HMAC | `hmac` 0.13.0 declared in `rust/Cargo.toml` (lines 84 and 95), **no call sites** | `hmac.compare_digest` in `huggingface_*.py` | none in the Rust runtime |
| Constant-time comparison | `subtle` 2.6 declared (line 85), **no call sites** | `hmac.compare_digest` | none in the Rust runtime |

[VERIFIED] No `rsa`, `md5`, or `x509-parser` crate appears in `rust/Cargo.lock`. `sha1` 0.11.0 is present through `zip` and `sqlx-mysql`; no call site in `rust/src` was found. [VERIFIED] No post-quantum crate other than `aws-lc-rs` is in either lockfile.

## 2. Cryptographic operations, by subsystem

### 2.1 Policy bundles and policy signatures [IMPLEMENTED]

- **Format:** `aigov.policy.v1` bundles. Signature records v1 (no `payload_version`), v2 (`payload_version: 2`) and v3 (`payload_version: 3`, with `alg` and `kid` inside the digest). Source: `docs/security/crypto-agility-and-pqc-plan.md` sections 1–2.
- **Signing (Python):** `python/aigov_py/policy_bundle_signing.py`, `sign_policy_bundle_ed25519` (line 307) and its record construction (lines 337–370). The signed message is `record_digest.encode("utf-8")` (line 357), where `record_digest` is `policy_signature_digest_v3(...)` (line 348). **The message is a bare 64-character hex string with no domain prefix.**
- **Verification (Rust):** `rust/src/policy_signing.rs`, `check_policy_record_crypto` (line 558). The message is `expected.as_bytes()` (line 629), checked with `verify_strict`. The v3 digest is computed by `policy_signature_digest_v3` (line 321).
- **Verification (Python):** `policy_bundle_signing.py` lines 566–612 (`vk.verify` at lines 579 and 612), same message.
- **Legacy v1/v2:** `rust/src/policy_signing.rs` lines 646–700 identify the key by trial over all trusted keys (`trial_kid`, line 690); v1 cannot carry an expiry.
- **Key source:** `load_trust_store_from_env` (`policy_signing.rs` line 178) reads `AIGOV_POLICY_TRUST_ED25519_JSON`.
- **Canonicalization:** `canonical_json_bytes` (`rust/src/canonical_json.rs` line 23) and `canonical_bytes` (`python/aigov_py/canonical_json.py` line 22). Keys are sorted, separators are compact, and non-ASCII is preserved. Parity is covered by `contracts/fixtures/signature-v3-digest-vectors.json`.
- **Timestamps:** `policy_signing.rs` lines 63–90 (`parse_rfc3339_utc`, `canonical_utc_timestamp`, `require_canonical_timestamp`). [VERIFIED] by reading: the legacy `require_canonical_timestamp` (line 77) trims whitespace before comparing. [UNVERIFIED] whether the legacy path accepts `:60` leap seconds: the same chrono round-trip that the hybrid path accepted (see the threat model, T-07) suggests it does, but this was not tested.

### 2.2 Hybrid audit-export envelope [IMPLEMENTED, opt-in]

- **Envelope:** `aigov.hybrid-audit-export.v1`. Both an Ed25519 and an ML-DSA-65 signature cover the same domain-separated canonical metadata (`DOMAIN = b"AIGOV-HYBRID-AUDIT-EXPORT-V1\0"`).
- **Rust:** `rust/src/hybrid_export_signing.rs`: `metadata_message` (line 52), `check_trust` (line 83), `sign_hybrid_export` (line 111), `verify_hybrid_export` (line 158). Ed25519 is checked with `verify_strict` (line 198) and ML-DSA-65 with `UnparsedPublicKey::new(&ML_DSA_65, ...)` (line 200). Error messages name the failing slot (lines 199 and 202).
- **Python:** `python/aigov_py/hybrid_export.py`: `_message` (line 124), `_trust` (line 104), `sign_hybrid_export` (line 135), `verify_hybrid_export` (line 172). The Ed25519 check is at line 204 and the ML-DSA check at line 208. The timestamp grammar is `_CANONICAL_TIMESTAMP` (line 70).
- **Key sizes:** ML-DSA-65 public key 1952 bytes, signature 3309 bytes (enforced by `_decode`, `hybrid_export.py` line 84).
- **Key identifiers:** `kid = SHA-256(raw public key)`, recomputed on verification (`_kid`, line 100; `sha256_hex_bytes` in Rust).
- **Fallback:** none. The verifier never accepts a legacy signature in this envelope ([VERIFIED] by test, `rust/tests/hybrid_signature_bitflip.rs` and `python/tests/test_hybrid_signature_bitflip.py`).
- **Key generation:** `rand::random` (`rust/src/bin/hybrid_export_once.rs` lines 79–80) and `os.urandom` (`hybrid_export.py` line 255). Seeds are written with mode 0600.

### 2.3 Audit export signatures (legacy v1–v3) [IMPLEMENTED]

- **Signing:** `python/aigov_py/audit_export_signing.py`, `sign_audit_export_ed25519` (line 283; signature at line 327). The signed message is `digest.encode("utf-8")`, a bare hex string.
- **Verification:** `rust/src/audit_export_signing.rs` line 422 (`verify_strict`); Python lines 436–452 (v3) and 497–511 (legacy).
- **Document digest:** `document_digest_sha256` (Rust line 165; Python `audit_export_signing.py` line 188). The digest covers the export without its `signatures` array. Since #589, integers are limited to `[-2^63, 2^64-1]` on both sides.
- **Legacy trial verification:** `legacy_trial_kid` (Rust line 500) and `_check_export_legacy_record` (Python line 458).

### 2.4 Key registry (operations, anchor, trust) [IMPLEMENTED]

- **Operation requests:** signed with Ed25519 under `OP_DOMAIN = b"aigov.key_op.v2\0"`. Rust `rust/src/key_registry.rs` line 28 and `verify_log` (line 386) with `vk.verify` (line 495); Python `python/aigov_py/trusted/keys.py` line 61 (`OP_DOMAIN`) and line 339 (verify).
- **Log integrity:** event hashes by `event_hash` (`key_registry.rs` line 69). The chain head is anchored in PostgreSQL (`AnchorState`, line 248; `check_anchor`, line 744). The anchor covers the registry head and the trust version and digest (`trust_version`, `trust_digest`).
- **Root keys:** `RootKey` (line 85). Trust anchors are root-signed events.
- **Purposes:** `DOMAINS` in `trusted/keys.py` (lines 74–79) maps `execution_authorization`, `reconciliation_evidence`, `policy_bundle` and `audit_export` to domain prefixes. Registry keys have a `purpose` field; keys are checked for purpose before use (`execution_authorization.rs` `signing_key_for`, lines 304–321).

### 2.5 Execution authorization and approvals [IMPLEMENTED]

- **Payload:** `AuthorizationPayload` (`rust/src/execution_authorization.rs` lines 29–52). Fields include `authorization_id`, `run_id`, `tool_name`, `args_binding_hash`, `policy_revision`, `executor_audience`, `approval_event_id`, `consequential_record_hash`, `issued_at_utc`, `expires_at_utc`, `signing_key_id`, `fencing_epoch`.
- **Signing:** `sign` (line 68) signs `signed_message` (line 62) = `DOMAIN_PREFIX (b"aigov.execution_authorization.v1\0", line 26) || canonical_json_bytes(payload)`.
- **Verification (Rust):** `verify_signature` (line 80).
- **Verification (Python):** `python/aigov_py/trusted/authorization.py`: `verify_authorization_signature` (line 31) with `AUTH_DOMAIN` (line 19) and a pinned public key. `verify_authorization_with_registry` (line 44) requires a trusted registry verdict and purpose `execution_authorization`.
- **Issuer key:** seed from `AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX` (`execution_authorization.rs` line 194) or `<seeds_dir>/<kid>.seed` (`signing_key_for`, line 304; permission check at lines 322–330). The seed is stored in an environment variable or a file on the host. [EXTERNAL] No KMS or HSM integration exists in this repository.
- **Governance preview (new since the audit snapshot, staging PR #596):** `POST /governance-preview` (`rust/src/aigov_api.rs` `post_governance_preview`, line 1837 at 5326db65) computes a bundle digest with `bundle_sha256`. It signs nothing and verifies nothing; it is an unsigned digest.
- **Replay:** not in the signature. Replay is refused by Core and the executor store, keyed by authorization identifiers (documentation in `trusted/authorization.py` lines 48–49). [VERIFIED] the Rust code path for that check was not located in this audit (see threat model T-03).
- **Persistence:** `rust/src/pg_ledger.rs` signs the authorization before commit (step 7 in the module header) and stores it with the consequential record.

### 2.6 Ledger and checkpoints [IMPLEMENTED, integrity only]

- **File-based ledger:** `rust/src/audit_store.rs`. Each record is `StoredRecord { prev_hash, record_hash, event_json }` (lines 41–45). `compute_record_hash(prev_hash, event_json) = SHA-256(prev_hash ‖ "\n" ‖ event_json)` (lines 91–97). Genesis is the constant `"GENESIS"` (line 23).
- **Checkpoints:** `LedgerCheckpoint { run_id, last_event_id, events_content_sha256, ts_utc }` (lines 48–56). Checkpoints are appended as plain records (`append_checkpoint`, line 838). **No signature field exists.** [VERIFIED]
- **PostgreSQL ledger:** `rust/src/pg_ledger.rs`. Stores signed authorizations and anchors the policy revision and registry head (`FOR SHARE` on anchor rows, module header lines 8–14). The Postgres decision chain is not anchored by an external signature in this audit's reading (unverified; see roadmap section on ledger checkpoints).
- **Event content digest:** `events_content_sha256` in exports is checked by `validate_events_content_sha256` (`audit_export_signing.py` lines 238–252).

### 2.7 Manifests, bundles, evidence packs, decision traces, receipts [IMPLEMENTED as digests; unsigned]

[VERIFIED] The following modules compute digests but contain no signing or verification code: `python/aigov_py/audit_export_manifest.py`, `python/aigov_py/audit_export_bundle.py`, `rust/src/bundle.rs`, `rust/src/audit_export.rs`, `rust/src/decision_trace.rs`, `rust/src/ai_decision_integrity.rs`, `rust/src/policy_anchor.rs`, `python/aigov_py/trusted/receipts.py` (`receipt_payload` line 32 hashes the outcome when no result exists).

Their integrity is bound only when a **signed export** (section 2.3) or a **signed policy bundle** (section 2.1) carries their digest. The signed export carries `bundle_sha256` and `events_content_sha256`. Manifests and receipts that are not carried inside a signed object are therefore unsigned security-relevant artifacts ([VERIFIED] threat T-05).

### 2.8 Authentication

- **OIDC / JWT:** `rust/src/oidc.rs` pins `ALGORITHM = Algorithm::RS256` (line 39). `rust/src/auth.rs` `rs256_validation` (line 143) pins `Algorithm::RS256`, checks issuer, audience and expiry. Tests show an HS256 token is refused by the RS256 policy (`auth.rs` lines 329–331). JWKS is fetched with the `reqwest` client (`auth.rs` line 78; `oidc.rs` line 433).
- **API keys:**
  - Environment path: `AIGOV_API_KEYS` and `AIGOV_API_KEYS_JSON` are plaintext. Lookup is `map.get(token)` in `rust/src/audit_api_key.rs` (line 89).
  - Hosted path: keyed by `key_fingerprint(token)` (`rust/src/api_usage.rs` lines 39–43), an unsalted SHA-256 of the full key.
  - Logs carry only the fingerprint (`audit_api_key.rs` line 525).
- **Constant-time comparison:** none in the Rust runtime ([VERIFIED] `subtle` has no call sites).

### 2.9 Transport

- **Inbound:** the Rust service (`axum`) does not terminate TLS. No `TlsAcceptor`, `bind_rustls` or `ServerConfig` appears in `rust/src` ([VERIFIED] grep). TLS is terminated outside the process.
- **Outbound HTTP clients:** five `reqwest::Client::builder()` calls: `rust/src/auth.rs:78` (JWKS), `rust/src/oidc.rs:433` (OIDC), `rust/src/fencing.rs:90` (fencing), `rust/src/rfc3161.rs:156` (TSA), `rust/adapters/immutable_s3/src/lib.rs:18`. None calls `use_rustls_tls()`, and the manifest enables `rustls-tls` **without** disabling default features ([VERIFIED]). With reqwest 0.12 this selects the native-tls backend, which on Linux is OpenSSL (`native-tls` 0.2.18 and `openssl` 0.10.82 are in the lock; the runtime image installs `libssl3`).
- **Database:** `sqlx` with `tls-rustls` (`rust/Cargo.toml` line 79). The rustls provider is `ring`, which has no ML-KEM.
- **Key exchange:** no post-quantum key exchange is configured anywhere in the repository. [VERIFIED] (no ML-KEM crate, and `ring` does not implement ML-KEM.)

### 2.10 Timestamps and time evidence

- **RFC 3161:** `rust/src/rfc3161.rs`. Request built by `build_timestamp_request` (line 125), imprint of the signature bytes by `signature_imprint` (line 137). Verification (`verify_timestamp_response`, line 376) runs the **`openssl` command found on `PATH`** (`run_openssl`, line 181; the same `Command::new("openssl")` also appears at line 451) with a per-run scratch directory under the system temp directory (line 175). CRL status is checked (`crl_status`, line 251). The Python counterpart is `python/aigov_py/rfc3161.py` (`verify_signature_timestamp`, line 300).
- **Sigstore (release provenance):** `python/aigov_py/sigstore_verify.py` uses `sigstore` `Verifier.production()` or `Verifier.staging()` (lines 19–26). CI attests release artifacts (`.github/workflows/keyless-signing-ci.yml`, job `attest`, `id-token: write`). [EXTERNAL] Fulcio, Rekor and the OIDC issuer.

### 2.11 Authorization of the runtime itself

- Tenant identity is derived from the API key (`require_tenant_id_from_api_key_for_ledger`, `audit_api_key.rs` line 306).
- Production refuses unsigned policy files (`aigov_api.rs` lines 133–140; `enforce_policy_file_trust`, lines 161–177). Staging accepts an unsigned file when `AIGOV_ALLOW_UNSIGNED_POLICY_FILE=1` and prints a warning (line 171 onward). [VERIFIED] This is a documented downgrade path.

## 3. Verified findings from this inventory

| ID | Finding | Evidence |
|---|---|---|
| F-01 | Policy-bundle and audit-export verifiers share one trust configuration and neither binds a key to a purpose | `cli.py` line 2106 and `rust/src/bin/sign_audit_export_once.rs` line 111 both read `AIGOV_POLICY_TRUST_ED25519_JSON`; `PolicyTrustStore` (`policy_signing.rs` line 15) and `TrustEd25519` have no purpose field |
| F-02 | Policy and export signatures sign a bare 64-character hex digest with no domain prefix | `policy_signing.rs` line 629; `audit_export_signing.rs` line 422; `policy_bundle_signing.py` lines 357, 579, 612; `audit_export_signing.py` lines 327, 452, 511 |
| F-03 | File-based ledger checkpoints are unsigned | `audit_store.rs` lines 48–56, 838 |
| F-04 | Manifests, receipts, decision traces and bundles are digests with no signature of their own | section 2.7 |
| F-05 | Legacy signature formats remain accepted by trial key search; v1 has no expiry | `policy_signing.rs` lines 646–700 (`trial_kid`, line 690); `audit_export_signing.rs` `legacy_trial_kid` (line 500) |
| F-06 | Staging can run an unsigned policy file | `aigov_api.rs` lines 171–177 (`enforce_policy_file_trust`, line 161) |
| F-07 | OpenSSL is the TLS backend of every outbound HTTP client, despite the `rustls-tls` feature | `Cargo.toml` line 74; five builders in section 2.9 |
| F-08 | RFC 3161 verification runs whichever `openssl` binary `PATH` resolves | `rfc3161.rs` lines 181–182 and 451 |
| F-09 | API keys in the environment path are plaintext, and comparison is not constant-time | `audit_api_key.rs` line 89 |
| F-10 | `hmac` and `subtle` are declared and unused | `Cargo.toml` lines 84–85 |
| F-11 | Ed25519 malleability is refused by both languages | `verify_strict` at four Rust call sites; PyNaCl refused `S+L` in an experiment (2026-12-18, see the threat model T-06) |
| F-12 | ML-DSA-65 interoperability holds in both directions and downgrade is refused | `python/tests/test_hybrid_export.py`, `rust/tests/hybrid_export.rs`, PR #589 |

## 4. Items not verified in this audit

- Whether the Postgres decision chain (`pg_ledger.rs`) is anchored by an external signature. The registry head is anchored; the decision chain was not traced end to end.
- The entropy of generated API keys and of signing seeds, beyond the code paths read.
- Whether `sha1` in the lock is reachable at runtime.
- Performance and storage figures (section 7 of the roadmap cites them as estimates only).
