# Cryptographic threat model

Status: audit snapshot on `origin/staging` `695a0482`. Labels: **[VERIFIED]** confirmed by reading code, by a test, or by an experiment; **[UNVERIFIED]** plausible but not tested; **[PROPOSED]** mitigation designed in `CRYPTOGRAPHIC_TRUST_LAYER.md`, not implemented.

This model covers cryptographic assurance only. It does not claim post-quantum security for the product. The only post-quantum primitive in the tree is ML-DSA-65 in the opt-in hybrid audit-export envelope.

## 1. Assets

| Asset | Protected by | Consequence if forged or altered |
|---|---|---|
| Governance policy (bundle) | Ed25519 signature (policy v1–v3), no hybrid | Every verdict under the policy is wrong |
| Execution authorization | Ed25519 (`execution_authorization.rs`, domain prefix) | Unauthorized consequential action |
| Approval records | Authorization chain and ledger hash | Action without human approval |
| Ledger (decision history) | SHA-256 chain; registry head anchored in PostgreSQL | History rewritten without detection |
| Audit exports and evidence bundles | Ed25519 (legacy) or hybrid (opt-in) | Evidence accepted that was never produced |
| Key registry | Ed25519 root-signed events, PostgreSQL anchor | Trusted keys replaced |
| API keys | Environment (plaintext) or SHA-256 fingerprint (hosted) | Tenant impersonation |
| Signing seeds | environment variable or file on host | Forgery of every artifact the seed signs |

## 2. Adversaries

- **A1 Insider with filesystem write** on an application host.
- **A2 Insider with database write** on the PostgreSQL anchor or ledger.
- **A3 Network attacker** between the service and its JWKS, TSA, etcd or object store.
- **A4 Tenant** holding a valid API key for one tenant.
- **A5 Compromised signer**, for example a host from which a seed was read.
- **A6 Future quantum adversary** able to compute discrete logarithms, factor RSA, or break ECDSA and Ed25519 (Shor's algorithm). Relevant to (a) forging new signatures after such a machine exists and (b) forging the signatures that bind historical evidence.
- **A7 Operator error**, for example running staging with unsigned policy or a wrong trust file.

## 3. Threats

### T-01 Classical signature forgery after a quantum break (A6) [VERIFIED reasoning, UNVERIFIED impact]

Every signature in production is Ed25519, RS256 (OIDC, JWKS) or an RFC 3161 TSA signature (RSA or ECDSA, CA-dependent). A quantum adversary can forge any of them and can forge **past** artifacts that were signed without a timestamp anchor.

- *Mitigation today:* ML-DSA-65 in the opt-in hybrid envelope. Its coverage is detached audit exports only (inventory section 2.2).
- *Residual risk:* policies, authorizations, ledger checkpoints and manifests have no post-quantum protection. Historical evidence signed only classically is forgeable after a quantum break unless it was anchored or timestamped earlier.
- *Proposed:* trust layer profiles `hybrid-v1` for the priority artifacts (trust layer section 5), and re-sealing of historical records (trust layer section 7).

### T-02 Harvest now, verify later for evidence (A6) [UNVERIFIED impact]

The evidence signatures are public. An adversary can store them now and check them later. This is a confidentiality-free risk: it becomes a forgery risk only once the adversary can produce a valid signature. Mitigation: anchoring and timestamping at signing time, which is what a re-seal provides.

### T-03 Replay of an authorization [VERIFIED partly]

- The authorization payload carries `issued_at_utc`, `expires_at_utc`, `approval_event_id`, `consequential_record_hash` and `fencing_epoch` (`rust/src/execution_authorization.rs` lines 29–52). The signature does not prevent reuse by itself.
- Replay is refused by Core and the executor store (`python/aigov_py/trusted/authorization.py` line 49). [UNVERIFIED] the Rust code that enforces single use was not located in this audit. A test named `python/tests/test_approval_single_use_two_instances.py` exercises the behaviour across two processes and passed in the full suite (1695 passed, PR #589 merge tree).
- *Proposed:* the envelope in the trust layer includes an explicit nonce or the authorization identifier in the signed message, so a verifier does not rely only on the store.

### T-04 Algorithm confusion and downgrade [VERIFIED]

- **Protected:** the policy and export verifiers accept only `alg = "Ed25519"` (`policy_signing.rs` `ALLOWED_SIGNATURE_ALGS`; `policy_bundle_signing.py` line 57). A record naming `ML-DSA-65` is refused with `unsupported signature alg` (test: `rust/tests/crypto_claims.rs`, `python/tests/test_rust_signed_interop.py`). The hybrid verifier has one fixed schema and never falls back (tests: `hybrid_signature_bitflip.rs`).
- **Protected:** OIDC accepts only RS256 (`oidc.rs` line 39; `auth.rs` line 143). An HS256 token is refused (`auth.rs` test around line 329).
- **Open downgrade 1: legacy formats.** v1 and v2 policy and export records are still accepted by trial key search (`policy_signing.rs` `trial_kid`, line 690; `audit_export_signing.rs` `legacy_trial_kid`, line 500). v1 has no expiry. [VERIFIED] by reading.
- **Open downgrade 2: unsigned policy in staging.** `AIGOV_ALLOW_UNSIGNED_POLICY_FILE=1` runs verdicts from an unsigned file and prints a warning (`aigov_api.rs` lines 161–177). Production refuses this flag (line 136). [VERIFIED]
- **Open downgrade 3: hybrid is opt-in.** A consumer that does not call the hybrid verifier accepts the classical signature alone. The documentation says so (`docs/security/hybrid-audit-export.md`, line 5). [VERIFIED]

### T-05 Unsigned security-critical artifacts [VERIFIED]

Manifests, bundles, decision traces, receipts and policy anchors compute digests but contain no signature code (inventory section 2.7). A manifest modified in place is detected only when a signed export or policy carries its digest. Evidence held outside a signed object is unsigned.

- *Proposed:* `evidence_manifest` v1 signed under the trust layer; receipts bound to a signed ledger checkpoint.

### T-06 Ed25519 malleability and non-canonical encodings [VERIFIED]

- Rust verifiers use `verify_strict` at four call sites (`audit_export_signing.rs` line 422; `hybrid_export_signing.rs` line 198; `policy_signing.rs` lines 629 and 692).
- PyNaCl (libsodium) refused a malleable `S+L` signature in an experiment run for this audit against the real signed message. Rust refused the same input with `Ed25519 verification failed`.
- Non-canonical base64 (unused trailing bits altered) is refused by both languages (experiment, same audit).

### T-07 Inconsistent canonicalization across languages [VERIFIED, partly fixed]

- **Fixed by PR #589 (merged):** Python accepted Unicode decimal digits in hybrid timestamps; Rust refused them. Now both accept only ASCII digits. Python accepted integers outside `[-2^63, 2^64-1]`; Rust refused them. Now both refuse them. Rust accepted leap seconds `:60` in the hybrid path; now refused.
- **Open 1:** the legacy policy timestamp check trims whitespace (`policy_signing.rs` `require_canonical_timestamp`, line 77). [VERIFIED] by reading.
- **Open 2:** whether the legacy policy path accepts leap seconds [UNVERIFIED]. The same chrono round trip that the hybrid path accepted suggests it does.
- **Open 3:** policy bundles and manifests serialize arbitrary JSON. The integer rule applies to export documents only. [VERIFIED] by reading.

### T-08 Cross-purpose key reuse [VERIFIED]

- The policy verifier and the audit-export verifier both read `AIGOV_POLICY_TRUST_ED25519_JSON` (`python/aigov_py/cli.py` line 2106; `rust/src/bin/sign_audit_export_once.rs` line 111). Neither trust structure has a purpose field (`policy_signing.rs` line 15; `TrustEd25519` in `policy_bundle_signing.py`).
- A key that is trusted in this configuration can therefore sign both policy records and export records. The two message spaces are different digests, so no existing record is forged by this. But the invariant "a key signs only for its purpose" is not enforced in code.
- The registry (`key_registry.rs`, `trusted/keys.py`) does enforce purpose, through `DOMAINS` and registry records. The policy and export paths do not.
- *Proposed:* purpose field per key record and purpose-bound domains (trust layer sections 3.1 and 3.4).

### T-09 Bare-digest signatures without a domain [VERIFIED]

Policy and export signatures sign the 64-character hex digest with no domain prefix (`policy_signing.rs` line 629; `audit_export_signing.rs` line 422; `policy_bundle_signing.py` lines 357, 579, 612; `audit_export_signing.py` lines 327, 452, 511). Separation relies on the digest being of a JSON object with a `payload_version` field. This is sound in practice, but it is not an explicit invariant, and it would not hold if a future artifact type reused the same key and digest format.

### T-10 Ledger rewrite (A2 with a capable A1) [VERIFIED]

- The file-based ledger chain is SHA-256 over `prev_hash ‖ "\n" ‖ event_json` (`rust/src/audit_store.rs` `compute_record_hash`, line 91). Checkpoints (`LedgerCheckpoint`, line 48) have no signature (`append_checkpoint`, line 838).
- An attacker with write access to the log file can rewrite the tail and recompute every hash after the change. No signature in the file-based path detects this.
- The key-registry head is anchored in PostgreSQL (`check_anchor`, `key_registry.rs` line 744). The decision chain in `pg_ledger.rs` was not traced end to end in this audit, so whether it is anchored is [UNVERIFIED].
- *Proposed:* signed `ledger_checkpoint` v1 with external anchoring (roadmap, Phase 3).

### T-11 Signing seed exposure (A1, A5) [VERIFIED]

- Execution authorization seed: environment variable `AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX` (`execution_authorization.rs` line 194) or `<seeds_dir>/<kid>.seed` (`signing_key_for`, line 304). The file must not be group- or world-readable (`execution_authorization.rs` lines 322–330, mode check at line 328).
- Python `LocalEd25519Signer` takes `seed_b64` directly (`trusted/signers.py` line 54–64).
- No KMS or HSM integration exists in this repository [EXTERNAL]. A seed in an environment variable is visible to every process that reads the environment.
- *Proposed:* `KeyProvider` interface with a local implementation first, and a KMS or HSM implementation as an external dependency with no change to the verifier.

### T-12 API key disclosure and weak comparison (A1, A4) [VERIFIED]

- The environment path keeps plaintext keys in a `HashMap` (`rust/src/audit_api_key.rs` line 89, `map.get(token)`).
- The hosted path keys on `key_fingerprint(token)`, an unsalted SHA-256 of the full key (`rust/src/api_usage.rs` lines 39–43). Logs carry only the fingerprint (`audit_api_key.rs` line 525).
- No constant-time comparison is used anywhere in the Rust runtime; `subtle` is declared and unused (`Cargo.toml` line 85).
- Unsalted hashing is acceptable only for keys with high entropy [UNVERIFIED] for the key generator.
- A4 (tenant) cannot read other tenants' keys through the logs; cross-tenant isolation through the ledger is covered by `rust/tests/tenant_isolation_http.rs` (passed in the full suite).

### T-13 Transport downgrade and TLS backend [VERIFIED]

- Every outbound HTTP client uses reqwest's default TLS, which is native-tls and OpenSSL on Linux. `rustls-tls` is enabled but not selected (`Cargo.toml` line 74; no `use_rustls_tls` call). The binary therefore links OpenSSL, and the runtime image installs `libssl3`.
- A3 can attack the JWKS, TSA, etcd and object-store connections through certificate validation. The default validation is that of OpenSSL; revocation (CRL, OCSP) is not configured in the code [UNVERIFIED].
- No post-quantum key exchange is available: no crate in either lockfile implements ML-KEM for these clients, and `ring` (used by sqlx's rustls) does not implement ML-KEM.

### T-14 RFC 3161 verifier trusts the PATH (A1) [VERIFIED]

`rust/src/rfc3161.rs` runs `Command::new("openssl")` (lines 182 and 451), which resolves through `PATH`. A process that controls `PATH` can substitute a verifier that reports success. The scratch directory is created under the temporary directory with a random name (line 175), which is not the main concern.

### T-15 Dead cryptographic dependencies [VERIFIED]

`hmac` 0.13.0 and `subtle` 2.6 are declared and unused. This is not a vulnerability. It is a signal that a constant-time comparison was intended and not implemented, and it inflates the audit surface.

### T-16 Operator downgrade by configuration [VERIFIED]

- Production requires a signed policy bundle (`aigov_api.rs` line 146).
- The unsigned-file flag is refused in production (line 136) and allowed in staging with a warning (line 171 onward).
- Trust configuration is read from environment JSON. Its integrity is the operator's responsibility (the trust file is not signed).

## 4. Residual-risk summary

| ID | Threat | Status | Priority |
|---|---|---|---|
| T-01 | Quantum forgery of classical signatures | not mitigated for most artifacts | high |
| T-03 | Authorization replay | partly enforced outside the signature | high |
| T-04 | Legacy and unsigned downgrade | open (legacy trial search; staging override; opt-in hybrid) | high |
| T-08 | Cross-purpose key reuse | open (policy and export trust) | medium |
| T-10 | Ledger rewrite | open for the file-based chain | high |
| T-11 | Seed exposure | open (no KMS) | high |
| T-12 | API key handling | partly mitigated (hosted fingerprint) | medium |
| T-13 | TLS backend, no PQ key exchange | open | medium |
| T-14 | PATH-resolved OpenSSL | open | medium |
| T-05 | Unsigned manifests and receipts | open | medium |
| T-07 | Canonicalization drift | partly fixed (PR #589) | low–medium |
| T-06 | Ed25519 malleability | mitigated and verified | low |
| T-09 | Bare-digest signatures | open as a design gap | low |
| T-15 | Dead dependencies | open | low |
| T-16 | Operator configuration | open by design | medium |

## 5. Explicit non-claims

- The product is not post-quantum secure. Only detached hybrid audit exports carry ML-DSA-65.
- No independent cryptographic review or certification has been performed.
- No FIPS 140 validation is claimed for `aws-lc-rs` or `cryptography` in the configuration used here.
- Performance and storage figures in the roadmap are estimates until measured.
