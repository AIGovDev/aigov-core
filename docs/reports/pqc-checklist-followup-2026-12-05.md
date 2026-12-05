# Audit report: post-#537 cryptographic checklist follow-up (2026-12-05)

Scope: PR #571 (`pqc/post-537-checklist`) against `staging` at `ce93a5e8` (PR #537 merged). The change is one CLI capability, its tests, one CI test-list entry, and documentation. It does not touch the Compliance Engine repository (F5 and F9 are excluded and remain open there), PR #553, PR #568, rulesets, Railway, Docker, or any production setting.

## What changed in the core path

- `python/aigov_py/cli.py`: `aigov policy verify-bundle --archival` prints one record per policy signature with its archival status, using the existing library check (`check_policy_bundle_archival`). It does not decide time. The TSA inputs (`--timestamp-ca-file`, `--timestamp-untrusted-file`, `--timestamp-policy-oid`, `--timestamp-crl`) are explicit and have no defaults. The exit status is 0 only when every signature is valid. The live check without `--archival` is unchanged.
- `python/tests/test_cli_policy_archival.py`: 10 tests through the CLI entry point (live check unchanged; valid, tampered, unknown key, revoked key, CRL without CA, no trust, and the three TSA options).
- `.github/workflows/python-aigov.yml`: the test file is added to the job's existing pytest list, so it runs on pull requests.
- Documentation: `docs/security/pqc-checklist-status-2026-12-05.md`, the plan's open-items table, the timestamp and key-rotation runbook, and `docs/release/production-readiness-checklist.md` (row L05 updated; G01 evidence extended).

## Verification

- Each of the 10 test functions was run directly, outside pytest, with scratch directories: 10 passed.
- The CLI was run on freshly signed bundles and each outcome matched the expected status and exit code.
- `py_compile` passed for the changed Python files.
- The pytest session of the working machine was blocked by its disk-space guard (8 GiB free required), so the test file was not run through pytest on that machine. The `python-aigov` job on this PR is the first pytest run of the file.

## Evaluation gate

- Local: 10 CLI test functions passed when run directly (outside pytest, for the disk-space reason above); CLI runs on signed bundles matched the expected outcomes; `py_compile` passed.
- CI on this PR: `python-aigov` runs the new file in its pytest list. Its result on the head is recorded in the PR, not claimed here.
- The compliance checks that failed on the first head of this PR failed only because this report lacked the two required headings. They were corrected in this commit. Final status of the checks is recorded on the PR.

## Human approval gate

Status: pending maintainer review. This report was not approved by its author. No merge or deployment is part of this change.

## Not claimed

- No production configuration, TLS, `sslmode`, KMS, trust store, CA, TSA provider, CRL source, or policy OID is verified or chosen.
- OCSP is not implemented.
- No post-quantum algorithm is implemented or required by any of the 81 checklist requirements. The post-quantum plan remains design only.
- Open checklist items (9 IDs, see the status counts in `docs/release/production-readiness-checklist.md`): G15, T09, T12, T13, T14, L09 (blocked), L06 (incomplete), L07 and L10 (not started). L08 is complete for the non-published candidate on `606174f`, verified by keyless-signing-ci run `47556579894`; it does not constitute a production release. Each needs an independent auditor, an independent VM, external hosts, a live deployment revision, a production signing key, or an owner decision. The checklist and the final acceptance matrix state the exact missing input for each.

## Blocker found on the merged head: CLA required status name (owner action)

- After `staging` received #568, the enforcement engine (`scripts/cla_enforcement.py`) publishes the status `CLA / agreement`. The staging rulesets still require `CLA v2 / agreement` (checked through the rules API). No workflow publishes the required name, so every pull request into `staging` cannot pass that required check.
- `docs/ci/cla-consolidation.md` §4 says the rename takes effect only after the owner edits the `Protect staging` and `Protect main` rulesets. That edit has not been made, and this change does not make it (rulesets are out of scope).
- Owner action: complete §4 (replace `CLA v2 / agreement` with `CLA / agreement` in both rulesets), or decide to keep the old name, which would mean reverting the rename in `scripts/cla_enforcement.py`, `tests/test_cla_presentation.py`, and the documents. Either way, verify on a test pull request.
- The `CLA v2 production` and `CLA v2 trusted shadow` failures on the merged head come from the definitions that were active before the merge; they check out `staging` and call scripts that the merge removed. They are not required checks.
