# smolagents synthetic SQLite checkpoint retention

## Evaluation gate

- PR #610 adds opt-in `--keep-evidence` to the synthetic smolagents demo. It preserves the ticket store at initialization and after the denied, approved and approved-no-op cases. Default output is unchanged and an existing checkpoint directory is refused.
- The SQLite backup API preserves committed state. Expected ticket state and cumulative effect count are `pending/0`, `pending/0`, `resolved/1` and `resolved/1`. Isolated local validation queried all four files with real SQLite and stubbed authorization, checked database integrity and confirmed the opt-out and CLI argument guards. Ruff and 17 targeted adapter/workflow tests passed.
- The updated agent-reference workflow exercises retention against the release Core and a CI PostgreSQL database, then queries each SQLite file read-only. This report does not claim that the hosted end-to-end run has passed. The existing offline trace/export verification remains separate.

## Human approval gate

No production system, real customer data, or deployment is involved. Only unsigned synthetic ticket state is retained; no authorization keys, executor database, or Core state is copied to the checkpoint directory. Hosted artifact upload remains limited to the two existing JSON exports. The snapshots are for inspecting the fixture, not evidence of a real effect, signer identity, or legal compliance. Normal branch protection and review apply.
