# Operational key lifecycle for the trust registry (2026-12-22)

## Scope

Phase 2: key generation and registration, safe rotation, revocation, and rollback protection, for the tenant-bound
registry (v3). Builds on the tenant-scoped registry (its own PR).

- `python -m aigov_py.key_lifecycle generate`: creates a hybrid pair. Seeds go to new files with owner-only permissions
  (`0600`) and are never printed; the output holds public keys, the Ed25519 key identifier, and the seed file paths.
  Seed files are created exclusively and are never overwritten.
- `register`: adds a key. A key is listed once; the same Ed25519 or ML-DSA-65 public key cannot appear twice.
- `rotate`: the old key ends at the cutover and the new key starts at the same instant, with the same purposes and tenants.
  A key that already has an end time, or is revoked, is not rotated, and a cutover before the old key was active is refused.
- `revoke`: sets the revocation time once. A revoked key cannot be revoked again, so the time cannot be moved later.
- Atomic writes: the registry and its state file are written to temporary files, fsynced, and renamed. A failed write
  leaves the registry unchanged and no temporary file behind.
- Rollback protection: a state file records the serial and SHA-256 of the registry this tool last wrote. A registry that
  does not match it (an older copy swapped in, or an edit made outside the tool) is refused before any change.
- Every write is validated by the strict v3 loader first; a registry the loader would refuse is never written.

## Tests

- `python/tests/test_key_lifecycle.py` (12): seeds are owner-only, never printed, and not overwritten; registration; duplicate
  refused; rotation windows meet exactly; a cutover before activation refused; revocation is final; a rolled-back registry is
  refused; an out-of-band edit is detected; a failed write leaves the registry unchanged; an unloadable registry is not edited;
  the CLI returns non-zero on refusal.

## Evaluation gate

Status: pass for the local checks below. Repository CI on the merge-group commit is the authority for merge.

- `python/tests/test_key_lifecycle.py`: 12 passed. Ruff check and format: pass.

## Limitations

- The state file is a local record. It detects a rollback against the last write by this tool; it does not stop an
  operator who replaces both the registry and its state file. An independent anchor for the registry is a Phase 3 item.
- Registry history is not stored. A historical verification must be given the archived registry snapshot that applied at
  the time; the snapshot is not reconstructed from the database.

## Human approval gate

Status: pending maintainer review.

Reviewer: pending.
