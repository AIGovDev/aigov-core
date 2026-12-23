# Phase 3, step 6: portable offline verification (2026-12-23)

## Scope

Phase 3 step 6: `evidence_verify_offline` verifies an evidence manifest from files only. It needs no database, no ledger
and no runtime. It checks, in order: the checkpoint chain's structure and signatures; the registry snapshot chain against the
administrator root; the manifest against the evidence bytes, the checkpoint chain and the snapshot chain.

- `rust/src/bin/evidence_verify_offline.rs`: the verifier. Exit 0 valid, 1 refused (with the stage), 2 usage or input error.
  The report is JSON on stdout and lists what was not checked.
- `rust/src/ledger_checkpoint.rs`: `verify_checkpoint_links` (structure and signatures, no ledger) is split out of
  `verify_checkpoint_chain`, which now calls it and adds the ledger checks. The existing checkpoint, anchor and state-head
  tests pass unchanged (16, 13 and 13).
- `rust/tests/evidence_verify_offline.rs`: 6 process-level tests. They generate a real bundle, run the built binary, and check
  exit codes and stages.

## What the offline verifier does not check

- The ledger contents (no ledger is present). A manifest is checked against the chains it is given, not against the database.
- The policy database.
- The authenticity of the trust roots and of the verification time (`--at`). These must come from a source the verifier trusts.

## Attacks and inputs tested

- Valid bundle: exit 0.
- Altered evidence: exit 1, stage `manifest`.
- Tampered snapshot: exit 1, stage `snapshots`.
- Tampered checkpoint: exit 1, stage `checkpoints`.
- Malformed invocation or time: exit 2.
- Historical: a manifest judged at its key time (`--key-time`) stays valid after the key's later revocation; judged now it is
  refused with `key_revoked`.

## Test results

- `cargo test --locked`: 726 passed, 0 failed, 50 ignored (716 at step 5 plus 6 offline tests plus 4 shared guard tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
