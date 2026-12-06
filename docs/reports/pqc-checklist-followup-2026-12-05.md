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

## Full Python suite on the current PR head (876a50f1): result, not a pass

- Guard: the suite started after the approved removal of `rust/target/` and `target-fault/` in another worktree (8,537 MiB free, above the 8,192 MiB guard).
- Result: 1610 passed, 141 skipped, 57 failed, 63 errors (571 s).
- Causes, from the error lines:
  - 73 errors and failures: `rust/target/release/aigov_audit` does not exist in this worktree (no release build here). Two further cases: `target-fault/release/aigov_audit` is absent, and two `cargo build` calls failed.
  - 9 + 4 + 3 + 2 cases: the volume ran out of space during the run (`No space left on device` in the pytest temporary directory). Free space fell from about 8.5 GiB at start to about 4.1 GiB after the run, and the temporary directory held about 2.1 GiB of this run's output.
  - 10 + 2 + 1 cases: PostgreSQL reported recovery mode after the volume was full.
- This is therefore not a valid full pass. A valid run needs the release binaries built, and about 4 GiB more free space than is available. Building them needs space that the start guard does not allow. The approved scope does not include further deletions.
- Owner or external dependency: free roughly 5 GiB on the volume, by an owner decision about what may be removed (candidates outside the approved scope: this session's pytest temporary directories and the stopped PostgreSQL scratch clusters). Or run the full suite in the existing nightly or release-validation workflow, which GitHub runs and which this task does not dispatch.

## CLA repair branch `fix/cla-main-entrypoint` → `main`: not applied (2026-12-06)

- Diff: two lines. Main's two CLA workflows now call `scripts/cla_enforcement.py` and `scripts/cla_audit.py`. Those scripts exist on `staging`, and the workflows check out `ref: staging`, so the call resolves at runtime.
- Not applied because the reviewed commit `1017d5d5` fails the staging security standard. Its checkouts remain `actions/checkout@v4`, a mutable tag, in privileged `pull_request_target` workflows. The commit message says "checkout stays pinned", which is not accurate for main. `staging` pins the same action to `11d5960a326750d5838078e36cf38b85af677262`, which GitHub reports as the commit of the `v4` tag. The staging test `test_cla_checkout_security` rejects mutable tags; main's own guard does not check this.
- Main's CLA test modules also fail at import (six modules), because they import scripts that exist only on `staging`. This was already true on unmodified `main`.
- Even after the repair, the workflows on main publish `CLA / agreement`. `Protect main` still requires `CLA v2 / agreement`, which nothing publishes. The exception would not produce the required check.
- Verified: the staging CLA test modules pass (73 tests), including unsigned contributor blocking, verified contributor approval, API failure, wrong bot identity, idempotency, concurrent writers and tampered evidence.
- Required owner decisions: (1) pin the main CLA checkouts to the verified SHA, which requires a new reviewed commit; (2) choose the canonical name for `Protect main` (`CLA / agreement` matches `Protect staging`). No ruleset or branch protection was changed.
