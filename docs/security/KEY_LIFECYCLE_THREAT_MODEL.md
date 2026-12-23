# Key lifecycle tooling: threat model and residual risks

Scope: `aigov_py.key_lifecycle` (generate, register, rotate, revoke) and the tenant-bound registry it edits.

## Enforced

- Seeds are written only to new `0600` files and are never printed. Tests check the mode and that no seed bytes appear in output.
- Concurrency: each change holds an exclusive, non-blocking lock. A second operation is refused. Tested.
- Crash consistency: each change is intent, registry, commit. A crash before the registry replacement leaves the change
  undone; a crash after it is committed on the next operation; any other registry state is refused. Tested at each step.
- Atomic writes: temporary file, fsync, rename. A failed write leaves the registry unchanged and no temporary file. Tested.
- Rotation has no gap and no overlap: the old key ends at the cutover and the new key starts there.
- Revocation is final: the revocation time cannot be moved later.
- Every write is validated by the strict loader first.

## Residual risks (need independent anchoring, Phase 3)

| Actor | Effect | Control here | Residual |
|---|---|---|---|
| Operator replaces the registry **and** its state file together | rollback of the registry goes undetected | none | not detected; needs an external anchor of the registry's hash |
| Attacker with write access to the registry directory | can delete the lock file or race a process not using the lock | lock is advisory (`flock`) | advisory locks only bind cooperating tools |
| Operator edits the registry by hand while the state says otherwise | detected, refused | state hash | a hand edit that also rewrites the state is undetected (as above) |
| Concurrent processes on different hosts (shared storage) | `flock` may not span hosts | per-host lock | cross-host serialisation needs the database or an external lock service |
| Key compromise before rotation | signatures made before revocation stay valid at their acceptance time | historical verification uses acceptance time | revocation time is operator-supplied; accepted revocation depends on the anchor |

The state file is a local record. Detecting simultaneous rollback of the registry and its state needs a checkpoint
published outside the host, which is part of the Phase 3 design.
