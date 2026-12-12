# Governance mode contract, Article 9–13 mapping, read-route tenant tests (2026-12-12)

## Scope

- `rust/src/governance_mode.rs` (new): parsing of `AIGOV_RUNTIME_GOVERNANCE_ENFORCEMENT` and the decision rules for `off`,
  `shadow` and `enforced` (allowlisted and not), with fail-closed overlays. No route calls it yet.
- `docs/governance/runtime_enforcement_gate.md`, `README.md`: corrected. The preview endpoint `POST /v1/runtime/evaluate` and the
  overlay producers (`governance_summary`, `control_evaluations`, `override_ref`) are specified but not implemented.
- `docs/regulatory/ai-act-obligations.json`: obligation for Article 13 added.
- `conformity/ai-act-control-mapping.json`: every control for Articles 9–13 has an `assessment` of kind `implementation` (with
  existing code paths) or `human_assessment` (with existing documents). New control for Article 13.
- `docs/regulatory/article-13-deployer-information.md` (new): what the software supports and what a person must assess.
- `scripts/conformity_workflow_check.py`: rejects a Articles 9–13 control without a valid assessment or with a missing ref.
- `rust/tests/oidc_gate_http.rs`: tenant-boundary test extended to every ledger read route.

## Evaluation gate

| Command (repository root or `rust/`) | Result |
|---|---|
| `cargo test --locked --lib governance_mode` | 9 passed, 0 failed |
| `cargo test --locked --lib` | 358 passed, 0 failed, 0 ignored |
| `cargo test --locked --test oidc_gate_http` | 1 passed, 0 failed |
| `cargo clippy --locked --lib -- -D warnings` | passed |
| `make conformity-workflow-check` | OK |
| negative control: remove the Article 12 assessment | validator exits 1 (file restored afterwards) |
| `make gate` | Report gate passed. |
| `make core-runtime-examples-check`, `reference-integrations-check`, `reconstructible-demo-check`, `runtime-packaging-check`, `runtime-observability-check`, `lineage-governance-check` | all passed |

## Human approval gate

- Not approved. The mode rules are a contract without a consumer until the preview endpoint is specified.
- The Article 13 entry paraphrases the obligation; verify it against the Official Journal text before citation. The mapping does
  not state legal compliance and does not certify it.
- Not verified: the dataset provenance script (Article 10) has no automated test in this repository.
