# Post-quantum migration roadmap

Status: **[APPROVED ROADMAP, Phases 0 and 1 in progress]**. The architectural decisions of 2026-12-19 are in `CRYPTOGRAPHIC_TRUST_LAYER.md` section 0 and apply to every phase below. Nothing here is implemented except where marked. Companion documents: `CRYPTOGRAPHIC_INVENTORY.md`, `CRYPTOGRAPHIC_TRUST_LAYER.md`, `CRYPTOGRAPHIC_THREAT_MODEL.md`. Baseline: `origin/staging` `695a0482`.

Objective: **independently verifiable, post-quantum-resistant governance evidence and authorization.** The phrase "quantum-safe" is not used for the product in this roadmap. Each phase states what it protects, what it does not, and how a third party verifies the claim.

## 0. Current state (implemented)

- ML-DSA-65 (FIPS 204) signatures: **detached audit exports only**, opt-in, both signatures required (`rust/src/hybrid_export_signing.rs`, `python/aigov_py/hybrid_export.py`; `docs/security/hybrid-audit-export.md`).
- Interoperability: Rust and Python sign and verify each other's hybrid envelopes (`python/tests/test_hybrid_export.py`, `python/tests/test_rust_signed_interop.py`, `contracts/fixtures/interop/`).
- Canonical rules aligned across languages for export integers and hybrid timestamps (PR #589, merged).
- Everything else is Ed25519, RS256 or RSA/ECDSA through external systems (inventory section 1).

Not implemented: post-quantum policies, authorizations, ledger checkpoints, evidence manifests; any post-quantum transport; any post-quantum key custody.

## 1. Principles for the roadmap

1. **Reuse, do not re-implement.** Phases 1–3 wrap `ed25519-dalek`/PyNaCl and `aws-lc-rs`/`cryptography` through the trust layer. No primitive, curve, hash or KEM is written in this repository.
2. **Additive and versioned.** New profiles and envelopes are added beside existing formats. Existing verifiers, golden vectors and ledger records are not modified.
3. **Each step is independently reviewable and reversible** until the production default changes, and that default change is a separate decision.
4. **No infrastructure changes** in this roadmap. Any service it needs (KMS, HSM, TSA, PQ-capable TLS proxy) is listed as external and not assumed.
5. **Measure before claiming.** Performance statements below are measured where noted; everything else is a target, not a result.

## 2. Phases

Each phase lists: scope, acceptance criteria (all must hold), security invariants it must keep (trust layer section 8), regression tests, and the PR boundary.

### Phase 0: architecture review and measurement (this change)

- **Scope:** the four documents. Repository-local benchmark of the reused primitives (below). No code.
- **Acceptance:**
  - Documents reviewed and the open decisions in `CRYPTOGRAPHIC_TRUST_LAYER.md` section 9 answered.
  - Rust benchmark added as a separate measurement (not yet run: see section 6).
- **Regression tests:** none (no behaviour change). The existing suite must stay green.
- **PR boundary:** two PRs. PR 0.1 is this documentation. PR 0.2 adds the reproducible Rust and Python benchmarks (`benchmarks/crypto/`), with recorded results and the environment they were measured in. Neither changes behaviour.

### Phase 1: Cryptographic Trust Layer core, no behaviour change

- **Scope:**
  - `contracts/crypto-trust/registry.json`: domains, purposes, profiles.
  - Rust module `rust/src/crypto_trust/` and Python package `python/aigov_py/crypto_trust/`: envelope types, strict verifier returning named reason codes, profile dispatch to the existing Ed25519 and ML-DSA-65 calls.
  - Shared vectors for valid and refused envelopes, reason codes included.
  - Legacy verifiers are not changed and do not call the new module.
- **Acceptance:**
  - Rust and Python return identical verdicts and reason codes on every shared vector.
  - Registry constants are identical in both languages (test fails on drift).
  - No existing test or golden vector changes.
  - `cargo test --locked`, `cargo clippy -D warnings`, `cargo fmt --all --check`, the Python smoke list, `make gate`, and `uv lock --check` pass.
- **Security invariants:** I-1, I-2, I-3, I-5, I-6.
- **Regression tests:**
  - unknown profile refused; unknown field refused; unknown purpose refused;
  - hybrid with only the Ed25519 signature refused, and only the ML-DSA-65 signature refused (both as cryptographic-step failures, following `rust/tests/hybrid_signature_bitflip.rs`);
  - digest mismatch refused; expired and not-yet-active key refused;
  - a registry constant changed in one language fails the parity test.
- **PR boundary:**
  - PR 1.1: the trust-file format (purpose and profile fields, canonical form), the domain and profile registry `contracts/crypto-trust/registry.json`, and shared vectors. No verifier code.
  - PR 1.2: Rust module `rust/src/crypto_trust.rs` and the shared-primitive helpers it needs (refactor of `hybrid_export_signing.rs` to expose its strict Ed25519 and ML-DSA-65 checks; no behaviour change). Rust tests run the shared vectors.
  - PR 1.3: Python module `python/aigov_py/crypto_trust.py`, reusing the existing `hybrid_export.py` primitives. Python tests run the same vectors. Parity test over the vector set.
  - Stacking: PR 1.2 and PR 1.3 depend on PR 1.1 only.

### Phase 2: purpose binding and explicit domains for classical artifacts

- **Scope:**
  - Optional `purposes` on trust entries. Default when absent: all purposes, so existing configurations keep their meaning.
  - A verifier switch `AIGOV_TRUST_PURPOSE_STRICT=1`, which refuses a key for an artifact type outside its purposes. Off by default in this phase.
  - v4 policy and export messages with explicit domains (`aigov.policy_bundle.v4`, `aigov.audit_export.v4`). v1–v3 messages unchanged.
- **Acceptance:**
  - A key trusted only for `policy_bundle` is refused for an audit export when strict mode is on, and accepted when it is off (both tested).
  - All existing golden vectors (`contracts/fixtures/signature-v3-digest-vectors.json`, `audit-export-v3-digest-vectors.json`, `rust/tests/fixtures/key_registry_v2`) unchanged, byte for byte.
  - The migration note lists which trust files lack purposes.
- **Security invariants:** I-1, I-4, I-7.
- **Regression tests:** the cross-purpose case above in both languages; golden-vector stability test; strict-mode-off behaviour identical to Phase 1.
- **PR boundary:** PR 2.1 explicit migration command for legacy trust files (writes a new purpose-scoped file, refuses to read legacy as new). PR 2.2 purpose-strict verification switch (off). PR 2.3 v4 domains for new versions only. Enabling strict mode by default is a separate later PR (Phase 6 decision).

### Phase 3: hybrid profile for governance artifacts

Each sub-phase is one PR, in this order. Each adds a new versioned artifact and leaves the previous one readable. All use profile `hybrid-v1`.

| Sub-phase | Artifact | Why this order | Notes |
|---|---|---|---|
| 3a | policy bundle v4 (`policy_bundle`) | a forged policy changes every verdict | signs the envelope; producer emits v3 and v4 during the dual period |
| 3b | ledger checkpoint v1 (`ledger_checkpoint`) | makes chain rewrites detectable against an external record | checkpoint = (chain head, event count, time). Signed head; anchored in PostgreSQL through the existing anchor pattern. Existing records untouched. |
| 3c | evidence manifest v1 (`evidence_manifest`) | closes inventory F-04 | manifest digests are signed; the signed export continues to carry `bundle_sha256` |
| 3d | execution authorization v2 (`execution_authorization`) | most consequential per use | issuer key pair in the registry, purpose `execution_authorization`; v1 verification kept |
| 3e | audit export v4 (`audit_export`) | makes hybrid the default for new exports | opt-in hybrid envelope already exists; this makes it the producer default after a dual period |

- **Acceptance per sub-phase:**
  - Rust-produced envelopes verify in Python and the reverse, for every field and every negative vector (tamper of each signed field, each slot missing or corrupted, revoked key, expired signature, wrong purpose, unknown profile).
  - Downgrade refused: an envelope with only the classical signature is refused by `hybrid-v1` verifiers, and the producer never emits it for a `hybrid-v1` artifact.
  - Performance budget met on the reference machine (proposed budget in section 6). Storage overhead recorded (section 6).
  - Dual period: producer emits both legacy and hybrid for a stated window; verifier policy decides which is required; rollback is a configuration change.
- **Security invariants:** I-1 to I-7.
- **Regression tests:** the vector suite in both languages; the bit-flip suite extended to each artifact type; a test that the producer of a `hybrid-v1` artifact always writes both signatures.
- **PR boundary:** one PR per sub-phase, each with its own vectors and migration note.

### Phase 4: historical evidence and re-sealing

- **Scope:**
  - Trust-version anchoring: every trust version is recorded in the anchor with its digest, so historical verification can select the version in force at an anchored sequence (`key_registry.rs` `AnchorState`, `check_anchor`).
  - Re-seal tool: writes new `hybrid-v1` envelopes over existing records by digest, with a retroactive marker and a timestamp from an RFC 3161 TSA (existing `rust/src/rfc3161.rs`) or an anchored event. Existing records are never modified.
  - Historical verifier mode: verdict as of time `T`.
- **Acceptance:**
  - Re-sealing a ledger segment leaves every legacy digest unchanged (test compares before and after).
  - Verdicts at time `T` are identical to the verdict an archived verifier build produced for the same inputs (golden test per archived version).
  - A re-seal made after the TSA time cannot be presented as made before it (test refuses).
- **Security invariants:** I-7, and "records are never rewritten" (trust layer section 7).
- **Regression tests:** the three acceptance tests above; a corrupted TSA token refused; a re-seal over a tampered record refused.
- **PR boundary:** PR 4.1 trust-version anchoring; PR 4.2 re-seal tool (dry run first); PR 4.3 historical mode.

### Phase 5: transport and key custody (external dependencies)

- **Transport:**
  - Decide the HTTP client backend. Option A: select rustls explicitly (`use_rustls_tls()` in the five builders listed in inventory section 2.9, and disable default features). This removes OpenSSL from the outbound path. Option B: keep OpenSSL. This needs a decision; the default is not a decision.
  - Post-quantum key exchange for TLS is an external dependency. It belongs to the TLS-terminating proxy in the operator's deployment unless the rustls provider used by the service supports a hybrid ML-KEM group. [UNVERIFIED] whether the `aws-lc-rs` provider in the locked rustls version exposes a hybrid ML-KEM group; this must be checked before any claim.
  - Replace the PATH-resolved `openssl` in `rust/src/rfc3161.rs` (lines 182 and 451) by an absolute path from configuration, or by a pure-Rust verifier after review. [PROPOSED]
- **Key custody:**
  - `KeyProvider` interface (trust layer section 3.5). First implementation: the current local seed. Second: a KMS or HSM backend. [EXTERNAL] Availability of ML-DSA-65 in any given KMS or HSM is not verified and must be confirmed with the provider.
- **Acceptance:** each option decided in an ADR with its threat-model row closed (T-11, T-13, T-14). No change in verifier behaviour.
- **PR boundary:** one PR per decision. Infrastructure changes are out of scope for this repository and are not made here.

### Phase 6: legacy retirement and default changes

- **Scope:** explicit decisions, each with its own PR and rollback:
  - strict purpose mode on by default (Phase 2 switch);
  - legacy v1 refused in production; v2 and v3 refused in production after the dual period;
  - unsigned policy file refused in staging (remove `AIGOV_ALLOW_UNSIGNED_POLICY_FILE`);
  - hybrid required for new exports, evidence manifests and checkpoints.
- **Acceptance:** each default change is preceded by a period in which the new verifier has run in parallel and disagreed with no artifact (recorded); historical verification (Phase 4) is unaffected.
- **Rollback:** a configuration switch for each default, until the legacy path is removed in a later release.

## 3. Interoperability plan

- **Shared vectors** are the contract. A vector is added for every new artifact type and every negative case, and both languages must produce the same verdict and reason code.
- **Canonicalization:** the integer and timestamp rules are aligned (PR #589). The remaining drift is listed in the threat model (T-07): the legacy whitespace trim, legacy leap-second handling, and integers in policy bundles and manifests. These are fixed in Phase 1 or Phase 2, each with vectors.
- **Ed25519 strictness:** `verify_strict` in Rust and libsodium in Python both refused the malleable `S+L` input (experiment, 2026-12-18). This is now a vector.

## 4. Migration risks

| Risk | Effect | Control |
|---|---|---|
| Verifier disagreement during dual period | an artifact verifies in one language only | shared vectors in CI; interop tests in `hybrid-crypto.yml` |
| Consumers without `pqc` extra | cannot verify hybrid artifacts | `pqc` extra is documented; `cryptography>=47,<52` pinned in `python/pyproject.toml`; the release notes must say so |
| Larger artifacts | more storage, more bandwidth | section 6 numbers; signatures stored in a separate table if needed (proposed) |
| Key rotation of a hybrid pair | a half-rotated pair is refused (by design) | rotate as a unit (trust layer 3.4) |
| Historical records | rewriting them would break the ledger | never rewrite; re-seal only (Phase 4) |
| Operator error on purpose configuration | legitimate keys refused | default preserves behaviour (Phase 2); migration note lists configurations |
| Clock skew on expiry checks | premature refusal | existing key-window checks and canonical timestamps; the expiry rules are tested |

## 5. Dependency security

- **Pinned:** `aws-lc-rs` is pinned exactly (`=1.19.0`, `rust/Cargo.toml`). `cryptography` is pinned to a range (`>=47,<52`) and locked to 51.0.1. `ed25519-dalek` 3.0.0 and `PyNaCl` 1.6.2 are locked.
- **Gated in CI:** `cargo audit` (`cargo-audit` job), `pip-audit`, Trivy on the repository (`dependency-scan`), Trivy on the runtime image (`container-runtime`). None is suppressed.
- **Open:**
  - the `reqwest` default-tls feature brings OpenSSL and `native-tls` into the binary (inventory section 2.9);
  - `hmac` and `subtle` are declared and unused;
  - `sha1` comes in through `zip` and `sqlx-mysql` (reachability not verified).
- **Required before Phase 3:** an ADR on the TLS backend (Phase 5) and removal of unused dependencies, each as its own PR.

## 6. Performance and storage

### Measured (Python, this repository's pinned libraries)

Benchmark run for this document: PyNaCl 1.6.2 and `cryptography` 51.0.1 (the locked versions), Python 3.11 in an ephemeral environment, a representative 400-byte signed message, medians over 300 iterations (Ed25519) and 100 iterations (ML-DSA-65). Machine: the audit workstation (Apple silicon). These numbers are indicative, not a benchmark of the service.

| Operation | Median |
|---|---|
| Ed25519 sign | 160 µs |
| Ed25519 verify | 468 µs |
| ML-DSA-65 sign | 157 µs |
| ML-DSA-65 verify | 49 µs |

Interpretation: at this scale, the classical and post-quantum signature costs are of the same order. The verification cost is not the limiting factor for governance artifacts; key handling and I/O are likely to be. The Rust numbers are not yet measured (Phase 0 item).

### Storage (exact, from FIPS 204 and the constants in the repository)

| Item | Ed25519 | ML-DSA-65 | Hybrid envelope |
|---|---|---|---|
| Public key | 32 bytes | 1952 bytes | not in envelope (held in trust record) |
| Signature | 64 bytes | 3309 bytes | 3373 bytes in total |
| Per artifact added by hybrid | — | 3309 bytes plus base64 (4412 bytes encoded) | about 4.4 KB encoded, plus metadata |

Public keys are not carried in envelopes; they belong to the trust record, which is versioned and small. A ledger checkpoint every 1000 events adds about 4.4 KB per 1000 events. A ledger checkpoint per event would add about 4.4 KB per event: not proposed.

### Proposed budget (to be confirmed by the Phase 3 benchmark)

- Hybrid verify of one artifact: under 1 ms per artifact on the reference machine, excluding I/O.
- Hybrid sign of one artifact: under 1 ms.
- Envelope size: under 8 KB encoded.

## 6a. Evaluation summary

| Area | Assessment |
|---|---|
| Cryptographic correctness | Rests on well-used libraries, with strict verification and tested negative cases. No new primitive. |
| Test coverage | Good for hybrid export (both directions, bit flips). Missing for the purpose binding, legacy trial search, and rotation and revocation at effective times. |
| Production security | Not established by this roadmap. Independent review required for the trust layer and each default change. |
| Interoperability | Strong for export integers and hybrid timestamps. Open for legacy timestamps and arbitrary JSON numbers in policies. |
| Migration | Additive and versioned, with dual periods and rollback switches. Historical records never rewritten. |

## 7. External dependencies

| Dependency | Needed for | Status |
|---|---|---|
| TSA (RFC 3161) trust roots and revocation data | Phase 4 timestamps | operator-provided, as today |
| KMS or HSM with ML-DSA-65 | Phase 5 key custody | [UNVERIFIED] availability |
| PQ-capable TLS at the proxy, or a rustls hybrid ML-KEM group | Phase 5 transport | [UNVERIFIED] |
| Sigstore (Fulcio, Rekor) | release provenance (classical, not in this roadmap's scope) | existing |
| FIPS 140 validation of `aws-lc-rs` or `cryptography` | any FIPS claim | not claimed; not verified |
| Independent cryptographic review | any production or certification claim | not started |

## 8. Explicit non-goals

- No custom cryptographic primitives.
- No claim that the product is post-quantum secure until Phases 3a–3e and 5 are complete and independently reviewed.
- No change to existing ledger records, historical evidence, or existing verifiers' results.
- No new infrastructure or Railway services.
- No weakening of CI or security gates to meet a phase; a failing gate blocks the phase.
