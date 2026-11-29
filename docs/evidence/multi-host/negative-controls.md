# Negative controls: multi-host model (measured at dd1adb8 + this change)

Reproduce:

```
cd python && AIGOV_TEST_FAULT_CORE_BIN=$PWD/../rust/target/release/aigov_audit AIGOV_TEST_CORE_BIN=$PWD/../rust/target/release/aigov_audit \
  PYTHONPATH=$PWD:$PWD/tests python -m pytest tests/test_multi_host_negative_controls.py -q
cd rust && AIGOV_TEST_PG_ADMIN_URL=postgresql://... cargo test --locked --test pg_ledger_pg -- --include-ignored
```

| Control | Setup | Observed | Meaning |
|---|---|---|---|
| NC-1 (single-host model) | approval on host A's ledger; consequential call sent to host B (its own ledger) | HTTP 400 `approval_not_found`; no authorization | Multi-host routing of an approval-bound call fails closed. An availability limit, not a safety defect. |
| NC-2 (single-host model) | approval recorded; ledger file copied to host B before any consumption; each host then consumes the approval | Both hosts authorized the same approval; each ledger holds one consumption | **Safety defect of file replication.** One approval authorizes on two hosts. Why multi-host requires a shared transactional store. |
| NC-3 (PostgreSQL, check-then-act) | eight hosts; each checks "not consumed", sleeps, then inserts; no unique key | More than one host authorized the approval | The race the requirements rule out. The database design uses a unique key written in the same transaction as the check. |

The PostgreSQL primitive's tests (`rust/tests/pg_ledger_pg.rs`, eight guarantee tests and the control) pass: concurrent appends from four hosts
keep one chain with no loss; a duplicate event id is recorded once across hosts; one approval authorizes once across four hosts (one
authorization, fifteen refused); a retry after a lost response returns the stored authorization; a signing refusal records nothing and
consumes nothing; an uncommitted transaction leaves nothing; an unrecorded approval is refused; an unreachable database refuses without
partial state.

These controls use one database and separate connection pools, which simulate separate hosts. They are not separate machines, separate
filesystems, or separate network identities. Phase 3 of the design covers that.
