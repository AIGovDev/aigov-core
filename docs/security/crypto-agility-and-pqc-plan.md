# Cryptographic agility and post-quantum migration plan

Status: **classical agility layer implemented and compile-checked; no post-quantum algorithm is in production code; nothing has been tested.**
Scope: AIGov Core, branch `feat/pqc-agility-on-537`, on top of PR #537 (`feat/production-readiness-hardening`).

AIGov is **not** "quantum-safe". This document does not change that statement.

## 1. Signature record versions

| Version | Digest covers | Status |
|---|---|---|
| v1 (no `payload_version`) | the document digest only | legacy; verify only |
| v2 (`payload_version: 2`) | document digest + `issuer_id`, `signer`, `created_at_utc`, `expires_at_utc` | legacy; verify only |
| v3 (`payload_version: 3`) | v2 fields + **`alg`** and **`kid`** | written by the signers in this change |

v3 record fields: `kind` (`"ed25519"`), `payload_version` (`3`), `alg`, `kid`, `signer`, `created_at_utc`, `expires_at_utc`, `payload_digest_sha256`, `signature` (`{"encoding":"base64","value":...}`). Export records also carry `issuer_id` and, as before, `canonical_payload`.

### Digest

Policy v3:
```
sha256(canonical_json({payload_version:3, alg, kid, policy_digest_sha256,
                       issuer_id, signer, created_at_utc, expires_at_utc}))
```
Export v3 is the same with the export payload fields and `document_sha256` added, as in v2.

`alg` and `kid` are inside the digest, so changing either one invalidates the signature. `payload_version` is inside the digest too, so a v3 record cannot be relabelled as v1 or v2: the digest would not match.

Python and Rust compute the same digest from the same canonical JSON (sorted keys, compact separators, UTF-8, `null` for absent expiry). This was **checked by reading both implementations, not by a shared test vector.** A shared vector test is the first item in section 9.

### `kid`

`kid` = lowercase hex SHA-256 of the raw 32-byte Ed25519 public key (64 characters). It is derived, never configured, so it cannot disagree with the key.

## 2. Verification of v3 (strict)

1. `alg` must be in the allowlist `{"Ed25519"}`. Anything else is refused.
2. `kid` must be 64 lowercase hex characters.
3. The digest is recomputed from the record's own fields; a mismatch is refused.
4. The key is **selected by `kid`**. Exactly one trusted key of the issuer must match. Other keys of the issuer are never tried.
5. The signature is verified with that key (`verify_strict` in Rust).

v1 and v2 remain verifiable as before: the key is found by trial among the issuer's keys, because those formats cannot name a key. v1 records cannot carry an expiry. Revocation (section 4) applies to them too.

## 3. Two verification modes

There are two entry points. They answer different questions, and neither one pretends to answer the other's.

### Live: `verify_policy_bundle_ed25519` / `verify_audit_export_ed25519_signature` (Python), `verify_policy_signatures` / `verify_audit_export_ed25519_signature` (Rust)

Used when a policy is enforced or an export is accepted **now**. Succeeds only if all hold:
- one record has a valid signature by a trusted key (section 2);
- its claimed expiry, if present, has **not** passed at the current time;
- its key is **not** listed as revoked.

Errors are returned for every other case. Live verification does not use `created_at_utc` to make any decision.

### Archival: `check_policy_bundle_archival` (Python), `check_policy_signatures_archival` (Rust), `check_audit_export_archival` (Python), `check_audit_export_archival` (Rust)

Used to check a historical artifact. Returns one report per record, never a single pass/fail, and never decides whether the artifact is acceptable. Each report has:
- `signature_valid`: the cryptographic result (digest and signature by a trusted key);
- `key_revoked`: whether the key is listed as revoked now;
- `claimed_created_at_utc`, `claimed_expires_at_utc`: copied from the record, **not verified**;
- `status`:
  - `invalid`: the signature or digest does not verify;
  - `signature_valid_time_unverified`: the signature verifies with a trusted, non-revoked key;
  - `key_revoked_time_unverified`: the signature verifies, but its key is revoked. Whether it was made before the revocation cannot be established, so it is not trusted.

Archival checks **do not apply expiry**. Expiry limits use; it does not make a historical signature invalid. The report does not state whether the artifact was expired at creation or later.

## 4. Time semantics

**Nothing in this repository establishes when a signature was produced.** `created_at_utc` is written by the signer and is covered by the signature, but a signer can write any time. No trusted timestamp authority, transparency log, or external checkpoint anchors signature creation times in this repository. The Ed25519 checkpoint attestation from PR #537 anchors ledger **states**, not signature creation times, and it is not used for signature times.

Consequences, implemented as follows:
- Live verification uses the **current** time against the claimed expiry. The expiry is signed, so only the signer can set it; a third party cannot shorten or extend it. Live verification never uses `created_at_utc` to decide anything.
- A revocation is judged **without** comparing times. A listed key is refused for live use, whatever time its signatures claim. The `revoked_at_utc` value in the trust configuration is an operator's claim, kept for audit only.
- Archival reports never say that a signature was produced before an expiry or a revocation. The claim is reported as a claim.

What would be needed to make archival timing verifiable (not implemented; the repository has no such mechanism): an RFC 3161 timestamp token or equivalent, or an external log that records signatures when they are made. Without one of these, the honest statement is "signed by a trusted key, time unverified".

## 5. Trust store

The trust store keeps its shape. One optional field is added:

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

- **Rotation** means adding the new public key next to the old one; both verify while both are listed. Removing the old key is a separate step: a v3 record naming a removed key then fails with a "no trusted key with kid" error. v1 and v2 records signed only by a removed key fail because no listed key verifies them.
- **Revocation** means adding `revoked_keys`. From that point, live verification refuses every signature by that key. Archival verification reports the signature as `key_revoked_time_unverified`. The key stays in `pubkeys_base64` so that archival signature checks still work.

Timestamps (`revoked_at_utc`, `created_at_utc`, `expires_at_utc`) must include a timezone offset. Python and Rust both refuse values without one.

## 6. Expiry differences from before

- **Rust, live**: expiry is now enforced for all versions in **all** environments, including `dev`. Previously v2 expiry was checked only outside `dev` and v1 could not carry expiry. Python always enforced it. The two now agree. **Behaviour change for `dev`**: an expired v2 policy signature is refused in `dev` too.
- **Python, live**: unchanged in effect: expiry enforced for v2 and v3; v1 cannot carry expiry.

## 7. Private signing keys

Already in PR #537 and unchanged here:
- `--private-key-file` is preferred. The file must not be group- or world-readable.
- `--private-key-base64` on the command line is refused unless `--allow-private-key-argv` is given.

Recommended follow-up, not done here: remove `--private-key-base64` and `--allow-private-key-argv` once no runbook uses them. A KMS-backed signer is the target.

## 8. Post-quantum migration plan

### Standards (NIST, finalized 13 August 2024)

- **FIPS 204, ML-DSA**: lattice-based signatures. Primary candidate to replace Ed25519 for bundle and export signatures.
- **FIPS 205, SLH-DSA**: hash-based signatures. Conservative backup, independent of lattice assumptions, with much larger signatures. Candidate for long-lived issuer trust roots, where size matters less than independence.
- **FIPS 203, ML-KEM**: key encapsulation. Relevant only where AIGov itself performs a key exchange. TLS key exchange is controlled by the platform (section 10).

These are NIST standards. They become **binding for AIGov only if a contract, a customer or a regulator requires them** (for example a FIPS-validated module). No such requirement was found in this repository.

### Steps (design only; none implemented)

1. **Done:** `alg` and `kid` bound into the digest; strict allowlist; `kid`-based key selection; live and archival verification separated; revocation with no time comparison.
2. **Next:** add a post-quantum algorithm name to the allowlist **only** together with a vetted implementation and test vectors. Keep `Ed25519` verifiable.
3. **Then:** a transition period with two signatures over the same digest (Ed25519 and the new algorithm), verifiers requiring an explicit policy for which must pass. Hybrid signatures are a transition tool, not a goal.
4. **Then:** new trust entries with the new keys; retire Ed25519 signing only after counterparties' verifiers accept the new records.
5. **Gate for each step:** an explicit owner decision, a documented rollback, and archival verification of a sample of historical artifacts.

Size note, to verify against FIPS 204 and the chosen library before use: ML-DSA public keys and signatures are roughly 1.9 KB and 3.3 KB at the 65 parameter set, against 32 and 64 bytes for Ed25519. `kid` derivation (SHA-256 of the public key) is unaffected by key size.

### Hashing and HMAC

SHA-256 (ledger chains, digests, API-key fingerprints) and HMAC-SHA256 (Stripe webhook verification) are **not changed**. Grover's algorithm reduces their preimage security to about 128 bits for SHA-256; this is considered adequate and no migration is planned without a concrete finding.

## 9. Open items and blockers

| Item | Blocker |
|---|---|
| Shared digest test vector for v3 (Python and Rust must produce the same hex for the same input) | Tests were not run, by instruction. The first thing to add after approval. |
| Archival timing verifiable | Needs a trusted timestamp or external log; not in the repository. |
| Checkpoint attestation has no rotation or revocation | Would extend PR #537's own code; needs the owner's decision on the attestation key lifecycle. Not duplicated here. |
| Policy-driven maximum key age (`max_active_signing_key_days`) | Declared in `trust/key-rotation-policy.json`, not enforced in code. Needs an operational definition. |
| Compliance Engine: `NODE_ENV` versus `AIGOV_ENVIRONMENT` in the dashboard, two API-key generators, `rsa` via `sqlx-mysql` | Different repository. Needs its own PR. Not changed here. |
| Production values of `AIGOV_POLICY_TRUST_ED25519_JSON`, `AIGOV_ENVIRONMENT`, TLS and `sslmode` | Not in the repository. Needs access to production configuration. |
| Whether any production artifact is signed and must be verified offline later | Not determinable from the repository. |
| Counterparties' verifiers accept v3 records | Not determinable from the repository. |
| CLI offers no archival mode | Only the Python and Rust library APIs expose archival checks. Adding a CLI flag is a separate decision. |
| Choice of post-quantum parameter set and library | Owner decision; needs vetted test vectors. |

## 10. Dependencies outside this repository

- **TLS termination and client key exchange** (Railway, Vercel, Supabase, managed PostgreSQL). Post-quantum hybrid key exchange depends on the platform's TLS stack and version.
- **Key management** (Google Cloud KMS for the checkpoint witness, Vercel KMS if used, Supabase keys). Supported algorithms are a provider fact; ML-DSA availability must be confirmed with the provider before any key is created there.
- **Cloud storage and object lock** (the enterprise S3 adapter is not in the repository).
- **Production configuration** (`AIGOV_POLICY_TRUST_ED25519_JSON`, `AIGOV_ENVIRONMENT`, key material).
- **Counterparties** that verify exports offline with their own tools.

## 11. Findings: status on the branch

Confidence: **verified** in code (file and line on this branch unless stated); **declared** in docs or configuration only; **unknown** from the repository.

| ID | Finding | Status | Confidence |
|---|---|---|---|
| F1 | Private signing key as a CLI argument | Mitigated by PR #537 (`--private-key-file`; argv opt-in only). Legacy flag remains. | verified |
| F2 | Expiry not enforced | Enforced in Python and Rust (live), for v2 and v3; v1 cannot carry expiry. Archival does not apply expiry. | verified |
| F3 | No key identification, rotation, or revocation | `kid` added; revocation added (live refusal, no time comparison); rotation by trust-list update. Policy-driven maximum key age not enforced. | verified (implementation); max age declared only |
| F5 | Two environment sources | Core: single source (`AIGOV_ENVIRONMENT`). Dashboard `NODE_ENV` mismatch is in the Compliance Engine; not changed here. | verified in both repositories |
| F6 | Local hash chain versus external anchoring | Not changed. PR #537 adds the checkpoint attestation; no second mechanism added. Attestation keys have no rotation or revocation yet. | verified |
| F8 | RSA dependency in the production build | Core: no `rsa` in `rust/Cargo.lock`. Compliance Engine: `rsa 0.9.10` via `sqlx-mysql` (default features); linking into the binary unverified. | verified (Core); unknown (CE binary) |
| F9 | Two API-key generators | Not in Core. Compliance Engine: UUID v4 (122 random bits) and `thread_rng` (192 bits). Not changed here. | verified in CE |
| F13 | Stripe webhook HMAC | Compliance Engine only. Constant-time comparison and timestamp tolerance confirmed there. Not changed. | verified in CE |
| — | Export and policy signatures lacked algorithm and key identifier | Added: v3 with `alg` and `kid` bound into the digest | verified (implementation; not tested) |
| — | Legacy trial over all issuer keys | Kept for v1 and v2 only; v3 never tries other keys | verified |
| — | Archival times presented as facts | Replaced: archival reports carry claimed times labelled unverified; no before/after decision | verified |

Earlier-audit claims that did **not** hold on the current code:
- "Core KMS provider (`VercelKMSProvider`) is part of production": it exists only on a research branch under `benchmarks/`, not on `origin/main`.
- "Dashboard issues HS256 session tokens in production": on the Compliance Engine's `origin/main`, production does not mint HS256.

## 12. Changes in this iteration

- Archival verification no longer compares claimed creation times with claimed revocation times. The previous code did, which presented a self-asserted time as a fact.
- Live verification no longer uses a reference time parameter (`as_of`) for expiry. It uses the current time only.
- Revocation is no longer time-compared: a listed key is refused for live use.
- Rust `verify_audit_export_ed25519_signature_as_of` and `verify_policy_signatures_as_of` were removed (they were added in the previous iteration and are replaced by the archival check functions).
- Python timestamps without a timezone offset are refused (matching Rust); previously they were treated as UTC.
- Existing test expectations updated to the new contract (not run): `payload_version == 2` → `3` for freshly signed records, with `alg` and `kid` checked; an unknown-version test uses version `4`.

## 13. Verification status

- `cargo check --lib --locked` and `cargo check --bins --locked` in `rust/`: **passed** (no errors or warnings reported; `Cargo.lock` unchanged).
- `python3 -m py_compile` on the changed Python modules and updated test files: **passed**.
- **Not run:** unit tests, integration tests, `cargo test`, CI workflows, cross-language digest vector checks. Behaviour described above is derived from reading the code.
- **Known test expectations that changed** (section 12) and **tests that still assume the old behaviour**: none identified by grep beyond those updated. Rust integration tests in `rust/tests/export_signature_binding.rs` use the signing helper and assert rejection of tampering and expiry; they were not re-read line by line after the change.
