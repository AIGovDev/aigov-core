# AIGov Core / Compliance Engine boundary

Status: **phase 1 (inventory, contract, housekeeping)**. No Python product module has been moved out of Core yet, and no Rust module has been moved at all. This document records the decisions, the verified state of both repositories, the ownership matrix, the stable contract, and the remaining phases.

Companion PR: `MonikaDvorackova/aigov-compliance-engine` branch `agent/core-boundary-phase1` (runtime-artifact cleanup and a pointer to this document).

## Decisions

1. **Canonical implementation.** AIGov Core is the single source of truth for authorization, policy enforcement, cryptographic verification, receipts, and audit-record integrity. Compliance Engine (CE) is the source of truth for product features, SDKs, clients, integrations, telemetry, and assurance. Differing files are reconciled by content and behaviour diff, never by overwriting one fork with the other.
2. **Package naming.** Public names in Core are kept. Distribution and crate collisions are removed on the CE side. Python import paths stay compatible where technically possible.
3. **HTTP.** Product HTTP handlers, the enterprise API, API-key management, rate limiting, and HTTP observability move to CE in stages. Core keeps authorization logic, security invariants and stable contracts. If Core needs a transport layer to run standalone, a minimal transport layer stays in Core and is documented as an exception. Complete mediation must not be weakened.
4. **Research and infrastructure.** No new repositories. Nothing is deleted in bulk. Research experiments stay in place for now. Fencing and other mechanisms required for the safe execution of authorized operations belong to Core.
5. **Runtime data.** Generated audit logs, backup files and per-run event files are removed from the CE HEAD. Git history is not rewritten. Needed test fixtures stay tracked.
6. **Pull requests** target `staging`. None is merged automatically.

## Verified state

| Item | Core (`AIGovDev/aigov-core`) | CE (`MonikaDvorackova/aigov-compliance-engine`) |
|---|---|---|
| Default / target branch | `staging` (head `022d693c`) | `main`; `staging` exists and is the PR target |
| Python package `aigov_py` | 143 files, `aigov-py 0.4.0-rc.1` | 126 files, `aigov-py 0.2.2` (**same distribution name**) |
| Rust crate | `aigov_audit 0.4.0-rc.1`, 79 files in `rust/src` | `aigov_audit 0.2.1` (**same crate name**), 74 files in `rust/src` |
| Python tests | 220 files, 2046 tests collected | 192 files |

Overlap of `python/aigov_py` (by blob SHA, path-matched):
- 55 files are byte-identical.
- 33 files differ.
- 55 files exist only in Core.
- 38 files exist only in CE.

Overlap of `rust/src` (path-matched): 5 identical, 40 differ.

Baseline verification:
- Core Rust, `cargo test --no-fail-fast` at `a73128f` (before the two newer commits on `staging`): **597 passed, 0 failed, 47 ignored**. Not re-run at `022d693c`.
- Core Python: 2046 tests collected. A full run did not complete because the test suite requires 8 GiB of free temporary space and the development machine had about 0.2 GiB free at the time. A partial run showed failures that are not yet classified. No Python baseline result is claimed.
- Secret history scan (gitleaks, Core, all 1297 commits): 8 findings, all false positives on review. One is a documented synthetic test fixture (`docs/reports/aigov-security-audit-2026-11-19.md`, allowlisted in `.gitleaks.toml`). Seven are `replace_with_…` placeholders or `${…}` variable references in curl headers. No live credential was identified. A heuristic scan is not a proof of absence.
- CE history scan: **not yet run** (no complete local clone). GitHub secret scanning is disabled on both repositories, so the scan must be done locally.

## Ownership matrix

| Responsibility | Owner | Notes |
|---|---|---|
| Authorization and policy enforcement (Rust) | Core | `rust/src` core modules |
| Policy bundle signing and verification (`policy_bundle_signing`) | Core | CE holds a weaker fork, see finding F1 |
| Receipts, executor, key lifecycle (`aigov_py/trusted/*`) | Core | 28 modules in the dependency closure of `trusted` |
| Audit export, signing, verification (`audit_export*`, `crypto_trust`, `rfc3161`, `sigstore_verify`) | Core | |
| Canonical JSON and audit-record integrity (`canonical_json`) | Core | 34 internal dependents, the most depended-on module |
| Fencing and safe execution mechanisms (`fencing_*`, `infra_fencing`, `fenced_target`, `failover`) | Core | Per decision 4, classified as required for safe execution |
| Stable Rust contracts | Core | |
| HTTP handlers, enterprise API, API keys, rate limiting, HTTP observability | CE (staged) | Core still has these, see finding F3 |
| CLI product layer (`cli.py`, `cli_config.py`, `cli_exit.py`) | CE | Core `cli.py` delegates verification to Core |
| SDK and client (`aigov/`, `client.py`, `runtime/client.py`) | CE | |
| Framework adapters (`runtime/adapters/*`) | CE | |
| Approvals client (`approve.py`) | CE | CE version is an HTTP client, Core version is local |
| Evidence artifact gate (`evidence_artifact_gate.py`) | Split | Verification functions to Core, hosted-submission and ledger reading to CE |
| Telemetry, assurance, product analytics | CE | |
| Research experiments (`experiments/`, `huggingface_*`, `pipeline_train.py`) | Undecided, temporarily in place | Decision 4: no moves in phase 1 |
| Examples (`examples/`, 368 files) | Mostly CE (integrations) | No moves in phase 1 |

Dependency graph facts (computed from `ast` over Core `python/`):
- Modules in the dependency closure of `aigov_py.trusted` are `canonical_json`, `policy_bundle_signing`, `runtime.client`, `runtime.exceptions`, `runtime.models`, and the `trusted` package. These must not leave Core.
- Core has no circular dependency on CE code.

## Findings

**F1 (P1, security): CE carries a weaker policy-signature verifier.** CE `python/aigov_py/policy_bundle_signing.py` has 8 top-level definitions. Core has 31. CE lacks the v2 and v3 digests, key activation and revocation windows, the canonical UTC timestamp rules, and archival status. CE's CLI (`python/aigov_py/cli.py`) imports `verify_policy_bundle_ed25519` from this weaker copy. Core exports the same public names. Until CE switches to Core, a policy bundle signed by a revoked or out-of-window key may verify in CE. This needs a fix in phase 2, and the owner should decide whether it needs an earlier hotfix.

**F2 (P2): colliding distribution and crate names.** Both repositories publish `aigov-py` and `aigov_audit`. The Python import namespace `aigov_py` is shared, so two installations overwrite each other's files. Phase 2 removes CE's copy of the shared modules and depends on a pinned Core release.

**F3 (P2): HTTP in Core.** Core's Rust crate depends on `axum`, `tower`, `tower-http`, `governor` and `reqwest`. Its HTTP modules are `aigov_api.rs`, `enterprise_api.rs`, `tenant_api_keys.rs`, `audit_api_key.rs`, `api_usage.rs`, `http_observability.rs` and `api_error.rs`. Route registrations: 17 in `aigov_api.rs`, 5 in `enterprise_api.rs`, 2 in test code of `audit_api_key.rs`. These move to CE in later phases, with a documented transport exception if Core needs one.

**F4 (P3): runtime data in the CE repository.** `rust/audit_log__default.jsonl`, `rust/audit_log.jsonl.bak.1769882967` and `rust/audit_log__default.jsonl.run.f6ae6783-….events` are generated. Phase 1 removes them. The root `audit_log__default.jsonl` is a test fixture (`scripts/release/test_ledger_export.py`) and is in the digest-bound list of the legacy-brand checker, so it stays in place.

**F5 (P3): stray files in CE.** `feat` is an empty file. `python/_ci_touch.txt` is used as a name in the path classifier `scripts/engineering_loc.py`. Neither is removed in phase 1.

## Stable contract (proposed, to be frozen in phase 2)

Core exposes, and CE may depend on:
- `aigov_py.policy_bundle_signing`: `load_trust_from_env_json`, `sign_policy_bundle_ed25519`, `verify_policy_bundle_ed25519`, `check_policy_bundle_archival`, `key_id_for_public_key`, `policy_signature_digest_v2`, `policy_signature_digest_v3`.
- `aigov_py.canonical_json`, `aigov_py.audit_export_signing`, `aigov_py.runtime.models`, `aigov_py.trusted` (public functions only).
- Rust binaries with the `_once` suffix (for example `sign_audit_export_once`, `verify_audit_export_bundle_once`), and the public modules of the `aigov_audit` library.

Contract rules:
- A breaking change to a listed symbol requires a deprecation entry in `CHANGELOG.md` and a migration path.
- CE pins a released Core version. It never vendors Core code.
- Core never imports CE code.

## Phases

- **Phase 1 (this PR pair).** Document the boundary. Remove CE runtime artifacts. No code moves, no behaviour change.
- **Phase 2.** CE depends on a pinned Core release for `policy_bundle_signing`, `canonical_json`, `audit_export_signing` and `trusted`. CE's copies are deleted. CE's distribution is renamed (for example `aigov-platform`), and CE-only modules move to a CE-owned namespace with a compatibility shim for the old `aigov_py` imports. This phase fixes F1 and F2.
- **Phase 3.** HTTP handlers, the enterprise API, API-key management, rate limiting and HTTP observability move from Core to CE behind a stable Core service interface.
- **Phase 4.** Research and infrastructure classification, in the order of the owner's decisions.

## Blockers and risks

- Local disk: the development machine is almost full (about 0.2 GiB free). Full Python and Rust test runs and a full CE clone are blocked until space is freed. The owner must free space, since the files in question are not generated by this work.
- CI: GitHub Actions on CE is disabled by billing. Local validation is the only evidence.
- Secret scanning is disabled on both repositories.
