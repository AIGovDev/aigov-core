# Post-#537 cryptographic checklist: status against `staging`

Date: 2026-12-05. Baseline: `staging` at `ce93a5e8` (PR #537 merged). Every status below was checked against the tree at that commit, not against earlier notes. "Closed" means the repository contains the code and a test or document that demonstrates it. "Blocked" names the external or operator input that is missing. Nothing here is a production claim.

## Items

| Item | Status | Evidence in the tree | Exact blocker or limit |
|---|---|---|---|
| CE F5: session signing depends on `NODE_ENV` | **Not in Core. Fixed only on a local, unpushed Compliance Engine commit** | Local commit `9b6f995a` on `feat/pqc-findings-ce` (CE repository). Not on any remote branch. `origin/main` has no `dashboard/lib/env/deploymentTier.ts`. | The change is in a separate repository and is not merged there. It cannot be included in a Core PR. Needs a CE pull request and review. |
| CE F9: API key entropy | **Not in Core. Fixed only in the unpushed CE commit** | On CE `origin/main`, `rust/src/tenant_api_keys.rs` still uses UUID v4 (`Uuid::new_v4().simple()`). | Same as F5. |
| CE F8, F13 | F8 refuted (no `rsa` in the runtime graph, per the plan). F13 verified (Stripe constant-time comparison). | Plan section 8. | None for Core. |
| Production environment, TLS, `sslmode`, KMS, trust store, production CA | **Blocked (operator access)** | `deployments/helm/aigov-core/values.yaml` and `deployments/kubernetes/configmap.yaml` set `AIGOV_ENVIRONMENT` to `prod`. No TLS ingress, `sslmode`, KMS or Vault definition is in the repository. | Real values are not in the repository and were not invented. Operator must supply them. |
| TSA provider, CA roots, policy OID, CRL source | **Implemented as explicit inputs; no provider, root, OID or CRL source chosen** | `python/aigov_py/rfc3161.py`, `rust/src/rfc3161.rs` (`crl_files`, `expected_policy_oid`, `untrusted_file`). Runbook section A. | Operator decisions: which provider, which root, which OID, which CRL source. |
| OCSP | **Not implemented, deliberately** | Runbook section A: CRL only. | No concrete requirement and no trust rule for OCSP responders. |
| CLI archival mode | **Closed by this follow-up PR** (see below) | `python/aigov_py/cli.py`, `policy verify-bundle --archival`. | None for the mode itself. Whether operators use it is their decision. |
| Checkpoint attestation (#537 module) | **Present**: `scripts/checkpoint_attestation.py`, with kid selection, lifecycle, `key_revoked_time_unverified`. | `scripts/test_checkpoint_attestation.py`. | Key rotation schedule and owner are operator decisions. |
| Checkpoint KMS adapter | **Not in this repository** | The runbook previously named `scripts/ledger/checkpoint_kms.py`; that file is not on `staging`. The runbook has been corrected. | Where the checkpoint private key lives is an operator decision. |
| Release provenance | **Script present**: `scripts/release/verify_release_provenance.py`, `scripts/release/release_signing.py` | Checklist L09. | L09 is blocked until the owner decides on a production signing key. |
| PQC migration (ML-DSA, SLH-DSA, ML-KEM, hybrid) | **Historical status on 2026-12-05: design only.** The opt-in hybrid audit-export implementation is now documented in [hybrid-audit-export.md](hybrid-audit-export.md). Other PQC surfaces remain outside that implementation. | Plan section 7. No PQC algorithm is in the allowlist (`ALG_ED25519` is the only accepted name in `rust/src/policy_signing.rs` and `python/aigov_py/policy_bundle_signing.py`). | Owner decision on parameter set and library; vetted test vectors are required first. |
| SHA-256 and HMAC-SHA256 | **Unchanged**, as the plan states. | Plan section 7. | None. |
| Managed PostgreSQL and independent hosts (T13) | **Blocked** | `python/tests/test_distributed_external_hosts.py` skips without `AIGOV_TEST_EXTERNAL_HOSTS` and `AIGOV_TEST_EXTERNAL_DB_URL`. | Needs two Core hosts and a managed test database. None available here. |
| Cross-organization trust | **Blocked** | Checklist T12 and the external-host specification. | Needs a second organization and its trust material. |
| TLA+ binding to Rust (R05, R06) | **Partly closed, not a refinement proof** | `formal/*.tla`, `formal/traces/*.json`, `scripts/formal/*.py`. Checklist R06 says "sampled traces; not a refinement proof". | A refinement proof is not claimed and is not in scope of this PR. |
| Independent security audit (G15) | **Blocked** | `docs/audit/independent-audit-package.md`, `docs/operations/independent-audit-scope.md`. | Requires an external auditor. |
| Docker recovery (T09, checklist row 36) | **Blocked** | `docs/operations/docker-io-recovery-2026-12-03.md`. Diagnosed, not recovered. | Recovery needs an approved maintenance procedure on the host. |

## What this follow-up PR changes

- `python/aigov_py/cli.py`: `aigov policy verify-bundle --archival` prints one JSON record per signature with `signature_valid`, `key_revoked`, `status`, `time_trust`, `verified_signing_time_utc` and `timestamp_reason`. Exit status is 0 only if every record's signature is valid. Time is never decided by the report. The timestamp inputs (`--timestamp-ca-file`, `--timestamp-untrusted-file`, `--timestamp-policy-oid`, `--timestamp-crl`) are explicit and have no defaults.
- `python/tests/test_cli_policy_archival.py`: tests of the CLI through its real entry point.
- This status document, the plan's open-items table, and the runbook (KMS sentence corrected; CLI usage added).

## Verification (this PR)

- Direct runs of the CLI on a freshly signed bundle, outside pytest: valid (`signature_valid_time_unverified`, exit 0), revoked key (`key_revoked_time_unverified`, exit 0, reported and not decided), tampered bundle (`invalid`, exit 1), unknown key (refused while loading trust, exit 1), CRL without CA (time stays unverified), no trust (exit 1).
- The pytest file `python/tests/test_cli_policy_archival.py` was **not executed**: the test suite's disk-space guard (8 GiB free required) refused to start on the machine used for this work.

## What this document does not claim

- No production configuration, TLS, KMS, trust store or CA is verified.
- No external service, provider, root, policy OID or CRL source is selected.
- No checklist item blocked on an external input is marked done.
