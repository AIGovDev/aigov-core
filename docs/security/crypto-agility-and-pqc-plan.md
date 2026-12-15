# Cryptographic agility and post-quantum migration plan

Status: **classical agility, key lifecycle, and optional RFC 3161 time verification are implemented and tested where stated below. An opt-in detached audit-export format implements Ed25519 plus ML-DSA-65. See [hybrid audit exports](hybrid-audit-export.md).** AIGov is **not** "quantum-safe".

Scope: AIGov Core, branch `feat/pqc-agility-on-537`, on top of PR #537 (`feat/production-readiness-hardening`, head `a6892144`). Compliance Engine changes are on its own branch `feat/pqc-findings-ce` (section 8).

## 1. Signature records

| Version | Digest covers | Status |
|---|---|---|
| v1 (no `payload_version`) | document digest only | legacy, verify only |
| v2 (`payload_version: 2`) | document digest + `issuer_id`, `signer`, `created_at_utc`, `expires_at_utc` | legacy, verify only |
| v3 (`payload_version: 3`) | v2 fields + **`alg`** + **`kid`** | written by the signers |

v3 fields: `kind` (`"ed25519"`), `payload_version` (`3`), `alg`, `kid`, `signer`, `created_at_utc`, `expires_at_utc`, `payload_digest_sha256`, `signature` (`{"encoding":"base64","value":...}`), and optionally `timestamp` (section 4). Export records also carry `issuer_id` and `canonical_payload`.

Policy v3 digest: `sha256(canonical_json({payload_version:3, alg, kid, policy_digest_sha256, issuer_id, signer, created_at_utc, expires_at_utc}))`. The export v3 digest uses the export payload fields and `document_sha256` in the same way.

`alg` and `kid` are inside the digest, so neither can be changed without invalidating the signature. `payload_version` is inside it too, so a v3 record cannot be relabelled as v1 or v2.

### Canonical timestamps (v3)

Times in v3 must be UTC, whole seconds, with a literal `Z`: `YYYY-MM-DDTHH:MM:SSZ`. Signers normalise their input to this form; verifiers refuse any other spelling (for example `+01:00`, fractional seconds, or a space separator). This keeps one digest per instant.

### `kid`

Lowercase hex SHA-256 of the raw 32-byte Ed25519 public key. It is derived, never configured, so it cannot disagree with the key.

### Shared digest vector

`contracts/fixtures/signature-v3-digest-vectors.json` holds two policy vectors and four rejected timestamp spellings. The expected canonical payloads were written out by hand and the digests were computed with `hashlib`, independently of the library code. Both languages reproduce them:
- Python: `python/tests/test_signature_v3_shared_vector.py` (7 tests, passed)
- Rust: `rust/tests/signature_v3_shared_vector.rs` (2 tests, passed)

The vector covers policy records only. Export digests are exercised by the existing export tests (Python and Rust), not by a shared vector.

### Signature interop (Rust signs, Python verifies)

`contracts/fixtures/interop/rust-signed-export-v3.json` is an export record signed by `rust/src/bin/sign_audit_export_once.rs` (v3, Ed25519). Only its public key is committed (`rust-signed-export-v3.trust.json`). `python/tests/test_rust_signed_interop.py` verifies it in Python and checks that tampered metadata, forged signature bytes, a wrong or unknown key, and `alg: "ML-DSA-65"` are all refused. The reverse direction (Python signs, Rust verifies) is covered by `python/tests/test_signed_audit_export_bundle_demo.py`, which runs the Rust verifier.

The legacy v3 accepted algorithm set is pinned by `python/tests/test_crypto_claims.py` and `rust/tests/crypto_claims.rs`: it is exactly `{Ed25519}`.

## 2. Verification of v3 (strict)

1. `alg` must be in the allowlist `{"Ed25519"}`.
2. `kid` must be 64 lowercase hex characters.
3. Timestamps must be canonical (section 1).
4. The digest is recomputed from the record's own fields; mismatch is refused.
5. The key is **selected by `kid`**. Exactly one trusted key of the issuer must match. Other keys are never tried.
6. The signature is verified with that key (`verify_strict` in Rust).

v1 and v2 remain verifiable: the key is found by trial, because those formats name no key. v1 cannot carry an expiry. Revocation and key-window rules (sections 3 and 5) apply to them too.

## 3. Key lifecycle

### Active period (`max_active_signing_key_days`)

The limit is defined **per issuer in the trust configuration** (`AIGOV_POLICY_TRUST_ED25519_JSON`). The Core repository does not contain `trust/key-rotation-policy.json`; the number is mentioned only in `docs/trust/key-rotation.md`, and the enforced value is the trust configuration.

```json
[{
  "issuer_id": "acme-security",
  "pubkeys_base64": ["<new key>", "<old key>"],
  "max_active_signing_key_days": 90,
  "key_activations": [
    {"kid": "<kid of new key>", "activated_at_utc": "2026-11-01T00:00:00Z"},
    {"kid": "<kid of old key>", "activated_at_utc": "2026-06-01T00:00:00Z"}
  ],
  "revoked_keys": []
}]
```

- **Source of `activated_at_utc`**: the operator writes it into the trust configuration when the key is introduced. It is never taken from the signed record, so a signer cannot make a key younger than it is.
- **Window status** at a reference time: `no_limit` (no limit configured), `active`, `not_yet_active`, `max_age_exceeded`, `no_activation_record` (a limit exists but the key has no activation entry). Only `no_limit` and `active` allow use.
- **Enforced when signing**: the Python CLI (`policy sign-bundle`, `sign-audit-export`) passes the trust configuration when `AIGOV_POLICY_TRUST_ED25519_JSON` is set. The key must be listed for the issuer, not revoked, and inside its window now. The Rust signer `sign_audit_export_once` does the same check when the variable is set. Without a trust configuration no lifecycle data exists, so no check runs; this is documented, not hidden.
- **Enforced when verifying live**: Python and Rust, policy and export.
- **Archival**: reports show the configured `key_activated_at_utc` and `max_active_signing_key_days`. The report never says the signature was made inside the window unless a verified timestamp says so (section 4).

### Rotation and removal

- **Add** a new key: add its public key to `pubkeys_base64` and an activation entry. Old and new both verify while both are listed (overlap).
- **Retire** a key: remove it from `pubkeys_base64`. Live verification of records naming it then fails; archival verification of such records reports them invalid, because their key is no longer in the trust configuration. Keep the key listed, marked as revoked, if historical records must remain checkable (section 4).
- **Revoke**: add `revoked_keys: [{kid, revoked_at_utc}]`. Live verification refuses every signature by that key. `revoked_at_utc` is an operator claim, kept for audit and for timestamp-based comparison (section 4).

## 4. Time semantics and RFC 3161

### What the repository can and cannot establish

- `created_at_utc` in a record is written by the signer and covered by the signature. **It is a claim, not a time source.** Nothing in the repository makes it trustworthy.
- Live verification uses the current time against the claimed expiry. The expiry is signed, so only the signer can set it. Live verification never uses `created_at_utc` to decide anything.
- Archival reports keep claimed times labelled as claims.

### RFC 3161 (Python, `python/aigov_py/rfc3161.py`)

A record may carry:
```json
"timestamp": {"type": "rfc3161", "token_base64": "<TimeStampResp, DER>", "nonce": 123456789}
```
The token must be an RFC 3161 response over the **SHA-256 of the raw signature bytes** (the record's `signature.value`), with the stored nonce. Verification (`verify_signature_timestamp`):
- rebuilds the TimeStampReq from the signature imprint and the nonce;
- runs `openssl ts -verify` against an **explicitly configured CA file** (and optional untrusted intermediates). OpenSSL checks the TSA signature, the certificate chain, the timeStamping purpose, the imprint and the nonce;
- reads `genTime` only after verification succeeds.

No TSA endpoint and no CA are configured by the repository. `request_timestamp` accepts only `https://` URLs supplied by the operator. Nothing here selects a provider.

Archival statuses (`archival_status`):
- `invalid`: the signature or digest does not verify.
- `signature_valid_time_unverified`: valid, key not revoked, no verified timestamp.
- `key_revoked_time_unverified`: valid, key revoked, no verified timestamp. Not trusted for time-based conclusions.
- `signature_valid_time_verified`: a fully verified timestamp (expected policy matched and TSA certificate not revoked at genTime), inside the window, not after a revocation.
- `signature_valid_time_partially_verified`: token verified, but policy not configured or revocation unknown. Never reported as fully verified.
- `timestamp_rejected`: token verified but TSA certificate revoked at genTime or policy mismatched; no time is established.
- `signed_after_revocation`: verified time is at or after the operator's revocation time.
- `signed_outside_active_period`: verified time is outside the key's configured window.

Time-based statuses appear **only** from a verified token. Without one, the time stays unverified and no status claims otherwise.

Python tests: `python/tests/test_rfc3161_timestamps.py` (16 tests passed, including the shared request-vector parity). They build a local test TSA with `openssl` (a fixture, not a trust root): valid token, wrong signature imprint, wrong nonce, untrusted root, missing CA file, plain-HTTP URL refused, and the archival status cases above.

**Rust parity: implemented** (`rust/src/rfc3161.rs`, `policy_signing::apply_timestamp`, `archival_status`). Same request bytes as Python (shared fixture `contracts/fixtures/rfc3161-request-vectors.json`), same verifier (`openssl ts -verify` against the configured CA; no new crate), same statuses. Rust tests: `rust/tests/rfc3161_vectors_and_tsa.rs` (6 passed), `rust/tests/archival_timestamps_policy.rs` (5 passed), unit tests in `rfc3161.rs` (4 passed). Timestamp parsing for `openssl ts -reply -text` handles single-space and double-space days in both languages.

## 5. Checkpoint attestation lifecycle (PR #537 module, extended)

`scripts/checkpoint_attestation.py` keeps the PR #537 statement and signature format, so existing attestations are unchanged.

- Trust maps `(issuer, tenant)` to a **single hex key** (legacy form, still accepted) or to a **list of key entries** `{public_key_hex, activated_at_utc?, revoked_at_utc?}`.
- **kid**: SHA-256 of the public key. It is an **envelope selector outside the signed statement**. The statement cannot carry it without changing the signed bytes, and existing attestations would stop verifying. A signature verifies only under the key the kid names, so the selector cannot be used to pick a different key.
- **Several keys without a kid are refused**, never tried in turn.
- **Overlap**: list both keys. **Removal**: delete the entry. **Revocation**: add `revoked_at_utc`.
- `attestation_status` returns `valid`, `key_revoked_time_unverified`, or `invalid`. The statement has no time, so the report never claims one.

Tests: `scripts/test_checkpoint_attestation.py` (8 tests passed, run with `python -m unittest discover -s scripts -p test_checkpoint_attestation.py` locally). The CI workflow was not run or edited.

## 6. Trust store format (summary)

Per issuer, optional fields: `max_active_signing_key_days`, `key_activations`, `revoked_keys`. Timestamps must include an offset (Python and Rust both refuse otherwise). Unknown fields are ignored by the loaders as before.

## 7. Post-quantum migration plan

### Standards (NIST, finalised 13 August 2024)
- **FIPS 204, ML-DSA**: used alongside Ed25519 for opt-in detached audit exports.
- **FIPS 205, SLH-DSA**: hash-based alternative, independent of lattice assumptions, much larger signatures. Candidate for long-lived issuer trust roots.
- **FIPS 203, ML-KEM**: key encapsulation. Relevant only where AIGov itself performs a key exchange. TLS is platform-controlled (section 9).

These are NIST standards. They become **binding for AIGov only if a contract, customer or regulator requires them**. No such requirement was found in the repositories.

### Migration steps
1. Done: `alg` and `kid` in the digest; strict allowlist; kid-based selection; live and archival separation; key windows; revocation without time comparison; RFC 3161 path (Python).
2. Implemented separately: detached hybrid audit-export signatures, requiring both Ed25519 and ML-DSA-65. Legacy v3 allowlists remain unchanged. See [hybrid audit exports](hybrid-audit-export.md).
3. Extend hybrid protection to other surfaces only after their trust and archival requirements are specified.
4. Then: new trust entries with the new keys; retire Ed25519 signing only after counterparties' verifiers accept the new records.
5. Gate for each step: an owner decision, a documented rollback, and archival verification of a sample of historical artifacts.

Size note (verify against FIPS 204 and the library before use): ML-DSA public keys and signatures are roughly 1.9 KB and 3.3 KB at the 65 parameter set, against 32 and 64 bytes for Ed25519. The `kid` derivation is unaffected.

### Hashing and HMAC
SHA-256 (ledger chains, digests, API-key fingerprints) and HMAC-SHA256 (Stripe webhook verification) are **not changed**. Grover's algorithm reduces SHA-256 preimage security to about 128 bits; this is considered adequate absent a concrete finding.

## 8. Compliance Engine findings (separate repository)

**Verification status:** the source paths in this section (for example `rust/src/tenant_registry.rs`, `rust/src/stripe_webhook.rs`) are in the Compliance Engine repository or in the hosted backend, not in AIGov Core. Neither `tenant_registry.rs` nor `stripe_webhook.rs` exists in this repository (checked on `staging` `f9a6748d`). The results below are the reported results of that separate work and were **not re-verified by the Core audit**.

Repository: `~/projekty/aigov-compliance-engine/aigov-compliance-engine`. Worked in a separate worktree `~/projekty/aigov-ce-pqc-wt` on branch `feat/pqc-findings-ce`, from `origin/main` `594fbddf`. Commit `9b6f995a` (local, not pushed). The user's checkout (`agent/release-engineering-preflight-gates`, one uncommitted change in `dashboard/AGENTS.md`) was not touched.

| Finding | Result | Evidence |
|---|---|---|
| F5: dashboard `NODE_ENV` versus AIGov environment | **Confirmed and fixed for security decisions.** Session signing fell back to a public development secret whenever `NODE_ENV` was not exactly `production`, even with `AIGOV_ENVIRONMENT=prod`. Now one resolver (`lib/env/deploymentTier.ts`) decides: `NODE_ENV=production` or any tier other than `dev`/`unset` is non-dev; unknown values fail closed. Switched: `sessionSigning.ts`, `mintDashboardAccessToken.ts`, `verifyDashboardAccessToken.ts`, `resolveSessionAccessToken.ts`, `hostedSessionConfiguration.ts`. Cookie `secure` flags and e-mail behaviour still use `NODE_ENV`; they are not trust decisions and were not changed. | `dashboard/lib/auth/sessionSigning.ts:26` (before) |
| F9: API key entropy | **Confirmed and fixed.** `tenant_api_keys.rs` used UUID v4 (122 random bits); `tenant_registry.rs` used 192 bits. Now 256 bits each. Stored value is SHA-256 of the whole token, so existing keys keep working. `hosted_provisioning.rs` uses two UUIDs (more than 244 bits) and was left as is. | `rust/src/tenant_api_keys.rs:25–26`, `rust/src/tenant_registry.rs:97–101` (before) |
| F8: `rsa` in the production build via `sqlx-mysql` | **Refuted.** `cargo tree --locked --target all -e normal` shows neither `rsa` nor `sqlx-mysql` in the runtime graph, before or after the change. `rsa` appears only under `[dev-dependencies]` of `aigov_audit`. The lockfile lists `sqlx-mysql` as a package, but it is not a runtime edge. A `default-features = false` change was tried and reverted because it removed nothing observable. | `cargo tree` output (read-only) |
| F13: Stripe HMAC | **Verified, unchanged.** Constant-time comparison (`ct_eq`), 300 s tolerance, signed payload `t.body`. | `rust/src/stripe_webhook.rs:35–98` |

Tests for the Compliance Engine: `cargo test --lib` (327 passed); `npx vitest run lib/env lib/auth` (112 passed, 4 skipped); `npx tsc --noEmit` clean. Dashboard dependencies were installed with `npm ci --ignore-scripts` (Node 20 is below the project's `^22.12.0` engine; tests ran anyway). Integration tests needing PostgreSQL were not run.

## 9. Production configuration and external dependencies

Read-only check of the repositories, names only (no values were printed):
- `deployments/helm/aigov-core/values.yaml` and `deployments/kubernetes/configmap.yaml` set `AIGOV_ENVIRONMENT` to `prod` in the Helm and Kubernetes defaults. Secret-bearing keys (`DATABASE_URL`, `AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX`, `AIGOV_API_KEYS`, `AIGOV_API_KEYS_JSON`, `AIGOV_PRINCIPALS_JSON`) are **empty** in the repository. Their real values come from outside.
- CI connects to **local test databases only** (`127.0.0.1`, `localhost`).
- **No TLS ingress, certificate, `sslmode` requirement, KMS, or Vault definition exists in the repository.** No Railway or Vercel configuration is tracked in Core.
- The docs describe production as **NO-GO** for several items (`docs/release/pilot-readiness.md`, witness and checkpoint readiness reports).

Unverifiable from here (needs operator access):
- whether production sets `DATABASE_URL` with `sslmode=require` or `verify-full`, and the database's TLS version;
- whether the ingress terminates TLS with a post-quantum-capable stack;
- which KMS (if any) holds production signing keys, and whether it supports ML-DSA;
- the real values of `AIGOV_POLICY_TRUST_ED25519_JSON` and its `key_activations`;
- whether production artifacts are signed and must be verified offline later.

Nothing in production was changed or deployed.

## 10. Verification log (earlier iterations)

Commands run, with results:
- `cargo check --lib --locked`, `cargo check --bins --locked`: passed.
- `cargo test --locked --lib` (Core, 338 tests): passed.
- `cargo test --locked --test export_signature_binding --test signing_seed_sources --test signature_v3_shared_vector`: 10, 2, 9 passed.
- Python with the project venv (`~/.venvs/aigov-py`, Python 3.13, pynacl 1.6.2, pytest 9.2.0):
  - shared vector: 7 passed;
  - key lifecycle: 8 passed;
  - RFC 3161: 13 passed;
  - signing, export and policy modules: 122 passed (earlier, before the RFC 3161 and lifecycle integration).
- `python -m unittest discover -s scripts -p test_checkpoint_attestation.py`: 8 passed.
- Full Python directory `python/tests`: 1457 passed, 258 skipped, **27 failed and 33 errors**. Attributed by reading the errors of the failing files: all 34 `FileNotFoundError` cases need `rust/target/release/aigov_audit` (not built here); 19 need `AIGOV_TEST_PG_ADMIN_URL` (no PostgreSQL test instance); 2 need `pg_controldata` output; 1 needs the `smolagents` module; 1 assertion failure in a DPV fencing test was not diagnosed. None of these tests exercises the signing code.
- Compliance Engine: as in section 8.

Not run: `cargo test` integration tests that need PostgreSQL or the release binary; CI workflows; the release build of `aigov_audit`.

## 11. Open items and blockers (earlier list; see the runbook and the status in section 13)

| Item | Blocker |
|---|---|
| Rust parity for RFC 3161 and verified-time statuses | **Closed** (#537): `rust/src/rfc3161.rs`, shared request vectors, parity tests. |
| Build the release binary and run the DPV and HTTP suites | **Closed locally** (#537 iterations 9–10); CI-verified on the #537 head. |
| Assertion failure in `test_shared_traces_fencing_dpv.py` | **Closed** (#537 section 13): locale of `pg_controldata` and `pg_ctl`. |
| Export records: shared vector | **Closed** (#537): `contracts/fixtures/audit-export-v3-digest-vectors.json`. |
| CLI archival mode | **Open until the follow-up PR merges**: see `docs/security/pqc-checklist-status-2026-12-05.md`. |
| Production values and TLS/KMS facts (section 9) | Operator access. |
| Checkpoint attestation key rotation policy | Only the mechanism exists; who rotates, and when, is an owner decision. |
| Compliance Engine: cookie `secure` and dev/e-mail `NODE_ENV` uses | Not trust decisions; left as they are. |
| Compliance Engine: `hosted_provisioning.rs` two-UUID keys | Already above 244 bits; left as is. |
| Post-quantum parameter set and library | Owner decision; needs vetted vectors. |

## 12. Confirmations

- Nothing was pushed, merged, deployed, or changed in PR #553.
- No production configuration was changed.
- No CI workflow was run or edited.
- Local commits only: Core `548987e9` and earlier; Compliance Engine `9b6f995a` on `feat/pqc-findings-ce`.

## 13. Iteration 5 (current)

- **Rust RFC 3161** implemented with parity to Python (section 4).
- **Audit export v3 shared vector**: `contracts/fixtures/audit-export-v3-digest-vectors.json` (two vectors, one ASCII and one with Unicode and an expiry). Expected values computed independently (sorted-key JSON through `json.dumps`, `hashlib`). Python test `python/tests/test_audit_export_v3_shared_vector.py` (2 passed); Rust test `rust/tests/audit_export_v3_shared_vector.rs` (1 passed). This vector is separate from the policy vector.
- **Fencing "assertion" failure, root cause found and fixed:**
  - The reported `assert 4 == 0` in the fencing group comes from `test_fencing_isolation_dpv.py::test_two_complete_etcd_suites_run_concurrently_and_both_pass`. The test runs a nested `pytest ... --timeout=300`, and the installed venv has no `pytest-timeout` plugin (not declared in `python/pyproject.toml`). Pytest exits with code 4 (usage error). **Not fixed**: the fix is a declaration decision (add the plugin to dev dependencies, or remove the flag), which is the owner's to make. It also needs `AIGOV_TEST_PG_ADMIN_URL` (see below), so it cannot pass here either way.
  - `test_shared_traces_fencing_dpv.py::test_faithful_trace...[former_primary_recovers_as_standby]` failed first with `no timeline in pg_controldata output`. The cause: `pg_controldata` on this machine prints Czech labels (`TimeLineID posledního checkpointu:`), and the parser expects English. The second parser (`Database cluster state:`) had the same defect. **Fixed** in `python/aigov_py/failover.py`: all PostgreSQL tools in that module run with `LC_ALL=C`/`LANG=C` through one helper.
  - The same trace then failed at `pg_ctl start`: the postmaster refused to start with "postmaster became multithreaded during startup" (hint: set `LC_ALL` to a valid locale). **Fixed** by the same C-locale environment for every `pg_*` call in `failover.py`. Also `python/tests/test_infra_fencing_dpv.py` starts a postmaster directly; it now gets the same environment. That file passes (8 tests).
- **Test runs (local, no shared database):**
  - `test_shared_traces_fencing_dpv.py`: 15 passed.
  - `test_failover_scenarios_dpv.py`, `test_failover_cycle_dpv.py` (error, see below), `test_failover_procedure_dpv.py`, `test_fencing_isolation_dpv.py` (failure, see above), `test_infra_fencing_dpv.py`: 28 passed, 3 skipped, 1 error, 2 failed in the combined run before the last test-file fix; `test_infra_fencing_dpv.py` now 8/8.
  - HTTP, approval, multi-host, event-id, partition and shared-trace WAL/approval groups: 18 errors, all `pg_guard.UnsafeTarget: AIGOV_TEST_PG_ADMIN_URL is not set`. **Not run against a database.** The guard refused the connection; nothing was created or deleted.
  - The fault-injection binary (`target-fault/release/aigov_audit`) was built with the Makefile's documented command, for the tests that need it.
  - The normal release binary (`rust/target/release/aigov_audit`) was built.
- **Compliance Engine**: no change this iteration.
- **Production and operations**: the checks in section 9 are unchanged. No production configuration was read beyond the names listed there, and nothing was changed. The TSA and checkpoint key procedures are in `docs/security/timestamp-and-key-rotation-runbook.md`.

### Blockers that need access or a decision

- **`AIGOV_TEST_PG_ADMIN_URL`** is not set. The 18 database-backed tests need a dedicated test PostgreSQL. Only the operator can say which instance is safe to use. Not connected here.
- **`pytest-timeout`** is needed by the etcd-suite test's nested run and is not declared. Owner decision.
- **TSA provider and trust root** are not chosen by the repository (runbook, section A).
- **Long-term archival** is only partly covered: expired TSA certificates are handled (chain at genTime), but OCSP is not implemented and CRL sources are operator-supplied (runbook, section A).
- **Checkpoint key rotation schedule and revocation policy** are owner decisions (runbook, section B).

## 14. Iteration 6

- **pytest-timeout**: declared as `pytest-timeout==2.4.0` in the `dev` extra of `python/pyproject.toml` (the version recorded in the SBOM, `docs/release/sbom/python-aigov.cdx.json`). The repository has no Python lockfile; the CI workflows install `pytest-timeout` unpinned and were not changed. The etcd-suite test (`test_fencing_isolation_dpv.py::test_two_complete_etcd_suites_run_concurrently_and_both_pass`) passes with the timeout protection kept (1 passed, 83 s).
- **RFC 3161 long-term validation, a real defect fixed**: `openssl ts -verify` without `-attime` checks the TSA certificate at the current time. A token issued while the certificate was valid was therefore rejected after the certificate expired ("certificate has expired"). Reproduced with a certificate valid for a 15-second window. Both implementations now read genTime from the TSA-signed TSTInfo and verify with `-attime <genTime>`. Regression tests pass in both languages (Python 18, Rust 8).
- **Limits that remain** (not claimed as solved): OCSP is not implemented; CRL sources and the expected TSA policy are operator decisions, and without them the time is at most partially verified. See the runbook, section A.
- **Database-backed tests**: still blocked. The only running PostgreSQL service on this machine (PostgreSQL 17, data directory `/Library/PostgreSQL/17/data`) is an installed server whose purpose is not documented here. Nothing in the repository designates it as a test instance, so it was not used and no connection was made. `AIGOV_TEST_PG_ADMIN_URL` is not set.

## 15. Iteration 7

- **TSA policy OID**: optional `expected_policy_oid` (Python `verify_signature_timestamp`, Rust `verify_signature_timestamp`). The TSTInfo policy is compared with it. Match gives `policy: matched`; mismatch gives `rejected`; absence gives `not_configured` and never a claim that a policy was verified.
- **TSA certificate revocation**: optional `crl_files` (operator-supplied PEM CRLs). Each CRL must verify against the configured CA with `openssl crl`. Outcomes: `not_revoked` (CRL issued at or after genTime without the serial, or the serial revoked only after genTime), `revoked` (serial revoked at or before genTime, so the time is `rejected`), `unknown` (no data, unverifiable CRL, stale CRL issued before genTime, or unreadable serial). OCSP is not implemented.
- **Trust levels**: `verified` (policy matched and not revoked), `partially_verified` (token ok, policy or revocation not established), `rejected`, `not_verified`. Archival statuses follow the same vocabulary in Python and Rust (`timestamp_rejected`, `signature_valid_time_partially_verified`).
- **Tests run (local, no CI)**: Python `test_tsa_policy_and_revocation.py` 10 passed (9 scenario tests plus the status vocabulary); Python `test_rfc3161_timestamps.py` and `test_key_lifecycle.py` 26 passed after the update. Rust `tsa_policy_and_revocation.rs` 10 passed; `rfc3161_vectors_and_tsa.rs` 8 passed; `archival_timestamps_policy.rs` 5 passed.
- **Stale expectations updated**: two Python and the corresponding Rust archival expectations now say `partially_verified` where no policy and no revocation data are configured.
- **Not claimed**: this does not make long-term timestamps fully verified by default. Full verification requires the operator to configure an expected policy and current CRL data.

## 16. Iteration 8

- **Isolated PostgreSQL instance**: a new cluster was initialised in a new temporary directory (`/tmp/aigov-pg-isolated.*`) with the Homebrew PostgreSQL 16 tools, listening only on `127.0.0.1:55433`, trust authentication for loopback, and its own socket directory. The existing PostgreSQL 17 data directory was not touched. `AIGOV_TEST_PG_ADMIN_URL` was set to `postgresql://postgres@127.0.0.1:55433/postgres` **only for the test processes**, and it contains no password. The admin URL passes `pg_guard` (local host, maintenance database `postgres`, no non-test marker).
- **Blocked tests now run**: approval single-use, multi-host negative controls, event-id cross-tenant, shared-traces approval, adversarial HTTP, asymmetric partition, shared-traces WAL, failover cycle (all green). Full Python directory against the isolated instance: 1676 passed, 115 skipped, 1 failure; the failure was the missing optional `smolagents` extra, installed at its pinned version (`smolagents==1.26.0`), after which that test passes (16/16).
- **Shared TSA revocation fixture**: `contracts/fixtures/tsa-revocation/` holds the test CA and TSA certificates, CRLs, three RFC 3161 tokens, and `manifest.json` with seven scenarios (not revoked, revoked only after genTime, revoked at or before genTime, stale CRL, no revocation data, CRL from another CA, policy mismatch). The fixture is regenerated by `generate_fixture.py`, which keeps the private keys in a temporary directory. Python (`test_tsa_revocation_fixture.py`, 7 passed) and Rust (`tsa_revocation_fixture.rs`, 1 passed) check the same files and the same expected statuses. This is a test PKI, not a production CA or CRL source.
- **OCSP**: not implemented. The only revocation path is CRL, stated in the runbook.

## 17. Iteration 9 (local verification only)

- **Isolated PostgreSQL**: the cluster created in iteration 8 (`/tmp/aigov-pg-isolated.Lqmwxc`, Homebrew PostgreSQL 16 tools, `initdb` by this work, loopback only on `127.0.0.1:55433`) was restarted and stopped again; the directory was kept. The PostgreSQL 17 installation in `/Library/PostgreSQL/17/data` was never used. Test database: `aigov_test_isolated_r8`, created in that cluster.
- **Rust PostgreSQL tests** (`--ignored` and opt-in): all green in documented disposable-test mode `AIGOV_DB_DURABILITY=single_node`, which the repository reserves for disposable one-node test databases. This mode is **not** the default `sync` mode, so these runs do not establish high-availability durability. The default `sync` mode was checked separately (see the iteration 10 note below).
- **Python**: skipped groups whose requirements the isolated cluster satisfies were run; destructive tests ran only on the dedicated test-named database with `AIGOV_PG_TEST_DESTRUCTIVE=1` set for that command.
- **Not run, with reasons**: Docker-based tests (Docker not available); external Core hosts (needs two Core URLs and a test database); Core container image (needs a built image); real Sigstore identity; Supabase and OAuth flows (needs live identity providers); the trusted-Core start for agent reference (not set up here); `two_volume_rollback_pg` (creates and attaches macOS disk images with `hdiutil`, a system-level change outside the test database, not approved).
- **CRL fixture**: the Python and Rust tests read the same `manifest.json` and the same seven scenarios and assert the same three values (policy, revocation, time trust) plus the verified flag. The fixture is a test PKI.
- **OCSP**: not implemented. Revocation is implemented only through CRLs.
- **Open operator decisions**: production CA, CRL source, and TSA policy OID; who runs the isolated database and when.

## 18. Iteration 10 (local verification only)

- **Synchronous durability, verified locally**: a separate primary (loopback 127.0.0.1:55434) and a streaming standby (127.0.0.1:55435, `application_name=standby1`) were created by `initdb` and `pg_basebackup` in a scratch directory. The standby reported `sync_state = sync`. The Rust ledger (22/22) and policy-anchor (18/18) tests passed in the default `sync` mode, with no `single_node` override. Both servers were stopped; directories kept. This does not make the environment production HA: it is one local standby, with no network failover and no fencing test on this pair.
- **Known limit of the first attempt**: setting `synchronous_standby_names` before a standby existed blocked `CREATE DATABASE` in `SyncRep`. The fix was to create the database first and enable the standby afterwards.
- **Fencing etcd port collision**: the cause was in the test harness (`scripts/fencing/etcd_cluster.sh`). `kill -9` returned before the killed member released its sockets, and the restart issued at once could fail to bind. The script now waits for the member to exit and for its ports to be free, and it records the port holder when they stay busy. Verified by the etcd-using modules (93 passed), not by a reproduction of the original failure.
- **Not run**: the full Python suite and the agent-reference Core tests. The test session refuses to start with less than 8192 MiB free in the temp directory; the volume had 8092 MiB free.

## 19. Reconciliation with the PR #537 head (final state; supersedes the "not run" notes in sections 17 and 18)

- **Branch**: the eight local commits (`d71de2fb` … `bdf8bcde`) were cherry-picked without conflicts onto the current PR #537 head `f8f17110`. None of their substance existed on that head. The divergent original branch is kept, with the backup ref `refs/backup/feat-pqc-agility-on-537-bdf8bcde`, a git bundle, and a patch of the uncommitted changes.
- **Validation on the reconciled tree**: full Python suite 1813 passed, 47 skipped (each skip is a missing external requirement: Docker, external hosts, Supabase or OAuth, Sigstore identity, the McNemar report, the Core image). Default Rust `cargo test --locked` passed. Ignored Rust PostgreSQL tests passed on the isolated single-node server (ledger 22, policy anchor 18, `tb_*` 4, API keys 1, registry 2) and in default `sync` mode on a local primary and streaming synchronous standby (ledger 22, policy anchor 18). The two-volume rollback passed on two distinct test-owned disk images, which the script removed afterwards. Agent-reference tests passed 27/27 against a local release Core.
- **Fencing harness**: the remote script already refused to start on busy ports, but `kill` returned before the member released its sockets, and `restart` did not check ports. The reconciled script waits for the member to exit and for its ports to be free before starting it, and records the port holder if they stay busy. The original failure was not reproduced in isolation (5 of 5 passed before the fix), so this is a plausible cause, not a demonstrated one.
- **Disk**: the full Python suite needs several GiB of temporary storage. Rebuildable Cargo outputs were removed (`target-fault/`, `rust/target/debug/`), which is what made the runs possible on this machine.
