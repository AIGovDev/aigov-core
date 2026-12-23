# Phase 3, step 2: independent checkpoint anchoring (2026-12-23)

## Scope

Phase 3 step 2: a witness signs an anchor for each ledger checkpoint, under a separate key and purpose (`ledger_anchor`).
The anchor log is append-only and is meant to be held outside the ledger administrator's control. Stacked on step 1
(`pqc/phase3-hybrid-ledger-checkpoints`).

- `contracts/crypto-trust/registry.json`, `rust/src/crypto_trust.rs`, `python/aigov_py/crypto_trust.py`: new purpose
  `ledger_anchor` (domain `aigov.ledger_anchor.v1`). The three copies agree; the existing parity tests check this.
- `rust/src/ledger_anchor.rs`: anchor payload, witness signing, anchor-chain verification, append-only witness log,
  witness-log extension check.
- `rust/tests/ledger_anchor.rs`: 13 tests.
- `docs/security/LEDGER_ANCHORING_THREAT_MODEL.md`: threats, detections, trust assumptions, residual risks.

## Status of independence

**Not validated.** The witness here writes a local file. That is a prototype. The mechanism can detect a rollback only if
the witness log is held by a party and under credentials the ledger administrator does not control. This repository does
not enforce that, and no separately administered witness has been deployed or tested. Do not describe this as independent
anchoring until that is done.

## Attacks tested

- Simultaneous rollback of the ledger and a re-signed, self-consistent checkpoint chain: refused, because the anchored
  checkpoint is missing from the presented chain.
- Ledger truncated under an intact checkpoint chain: refused.
- Rewrite of an anchored head with the chain re-linked: refused.
- Tampered anchor: refused.
- Operator key used to sign an anchor: refused (`no_key_for_purpose`).
- Witness key not yet active at the verifier key time: refused.
- Non-canonical witness inputs, including leap seconds: refused.
- Witness log: an anchor that does not extend the end is refused on append; a shorter or diverging log is refused by the
  extension check.

## Test results

- `cargo test --locked`: 676 passed, 0 failed, 50 ignored (663 at step 1 plus 13 new tests).
- `cargo clippy --locked --lib -- -D warnings`: pass. `cargo fmt --all --check`: pass.
- `make gate`: pass.
- Python: `tests/test_crypto_trust_reference.py`, `tests/test_crypto_trust_interop.py`, `tests/test_hybrid_export.py`:
  124 passed, 0 skipped, with the Rust helper binaries. Registry parity holds with the new purpose.

## Evaluation gate

Status: pass for the local checks above. Repository CI on the PR head is the authority for merge.

## Human approval gate

Status: pending maintainer review. The independence claim must not be made until a separately administered witness is
deployed and validated.

Reviewer: pending.
