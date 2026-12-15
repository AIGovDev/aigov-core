# Read-only overlap report: PR #537 against current staging (2026-12-03)

Scope: analysis only. PR #537 (`feat/production-readiness-hardening`, base `staging`) was not modified, rebased, merged or commented on. Follow-up PR for the post-merge #553 work: #563 (`chore/post-merge-553-validation`).

## 1. Relationship between the branches

- #537 was branched from `c43c1cb` (staging after the #553 merge), so it already contains everything from #553. Its own changes are measured from `c43c1cb` (its merge base). It has 86 commits not on staging; 55 files differ from staging.
- #563 changes six files, all of them outside #537's changes: `.github/workflows/release-validation.yml`, `python/tests/test_fencing_isolation_dpv.py`, the checklist, and three new documents.
- **File overlap between #563 and #537's own changes: none.**

## 2. Files changed by both #553 and #537 (twelve)

Sizes are lines changed: #553 relative to its pre-merge base `03b599a`; #537 relative to its own merge base `c43c1cb`.

| File | #553 | #537 own | Risk |
|---|---|---|---|
| `rust/src/aigov_api.rs` | +671 −45 | +4 −1 | Low: #537 is a small edit on top of the merged code |
| `rust/src/pg_ledger.rs` | +466 −89 | +11 −0 | Low to medium: #537 adds to the merged code |
| `rust/tests/pg_ledger_pg.rs` | +241 −23 | +871 −67 | **High**: #537 rewrites much of the PostgreSQL ledger test file; both sides test the same behaviour |
| `rust/tests/common/mod.rs` | +103 −5 | +35 −8 | Medium: shared test helpers |
| `rust/src/audit_export.rs` | +43 −11 | +12 −9 | Medium |
| `rust/src/bundle.rs` | +1 −1 | +1 −4 | Low |
| `rust/src/db.rs` | +1 −1 | +0 −1 | Low: #537 removes a line that #553 changed |
| `docs/architecture/multi-host-core.md` | +16 −2 | +11 −9 | Medium: documentation conflict likely |
| `Dockerfile` | +26 −1 | +1 −0 | Low |
| `deployments/helm/aigov-core/templates/deployment.yaml` | +19 −2 | +2 −0 | Low |
| `scripts/helm/write_ci_values.py` | +28 −0 | +1 −1 | Low |
| `research/lesswrong-control/control_benchmark.py` | +3 −3 | +1 −1 | Low |

## 3. Integration risks

1. **`rust/tests/pg_ledger_pg.rs` (high).** #537 has 871 added lines in a file that #553 also reworked. Duplicated coverage is likely; the two sets of tests may assert different things about the same transactions. Review both before either merges.
2. **CI environment overlap.** #537's commit messages describe changes to the PostgreSQL test admin URL (`point the ledger test admin URL at the postgres maintenance database`) and the owner id for the ledger run. #563 sets `AIGOV_TEST_PG_ADMIN_URL` and the other PostgreSQL variables in `release-validation.yml`. The two are in different workflows, but the values must agree with the service containers.
3. **Checklist and report.** #537 has 86 commits; if it edits the canonical checklist, the 81-row table and the counts will conflict with #563. #563 changes the L02, L06, T09, T12, T13, T14, G15 and L09 rows and the counts. Resolve by choosing one owner for the checklist after #537 lands.
4. **Helm and Docker.** Both PRs change the deployment and image build; a reproducibility check (`reproducibility-ci.yml`) must run on the merged head.
5. **Order of merge.** Merging #563 first changes nothing in #537's files, so it does not force #537 to rebase; merging #537 first requires #563's checklist to be updated after it.

## 4. Recommended order (owner decision)

1. Merge #563 (no file overlap; documents and CI only), after its CI is green.
2. Review #537 against the merged staging, starting with `rust/tests/pg_ledger_pg.rs` and the checklist.
3. Run the full validation (T12 criteria) on the merged result.

Nothing in this report merges, deploys or publishes.
