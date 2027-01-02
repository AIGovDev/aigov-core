# Commit semantics: what a Core answer may and may not cause

Status: specified and tested (2027-01-02). Applies to the Python trusted SDK executor (`python/aigov_py/trusted/executor.py`,
`core.py`) and to the hybrid authorization contract (approval-authority-http-contract.md, sections 3.3, 3.6 and 5).

## The four states

| State | Meaning | May it lead to the side effect? |
|---|---|---|
| **NEW** | Core recorded this commit in this call (200, ok and authorized). | Yes, once, after this executor has recorded the NEW commit in its own history. |
| **ALREADY** | Core already holds a commit with this event id (409 DUPLICATE_EVENT_ID). | **No, never on its own.** It is evidence that an earlier attempt committed. The record is read back (contract 3.6) and confirmed. The side effect is not run here. |
| **UNKNOWN** | No definitive answer: a lost response, an unreachable Core or record read-back. | No. Nothing is claimed; nothing is performed. The reservation stays for recovery. |
| **EXECUTED** | The external side effect ran here, after a NEW commit recorded by this executor. | Not a commit state: the fact that the side effect ran. |

A duplicate answer grants nothing by itself. Permission to perform comes only from this executor's own recorded NEW commit, and the
duplicate never substitutes for it.

## Rules

1. `CoreClient.commit_outcome` classifies Core's answer into NEW, ALREADY, REFUSED or UNAVAILABLE. Only a 200 with `ok` and `authorized`
   is NEW. A 409 with `DUPLICATE_EVENT_ID` is ALREADY. Any other refusal is REFUSED with Core's code (or `http_<status>`). Anything else,
   including an unreadable answer, is UNAVAILABLE.
2. On NEW, the executor appends `commit_recorded` to its own append-only history **before** the side effect. If that append fails, the
   side effect does not run (`store_unavailable`).
3. On ALREADY, the executor reads the run's records back (`GET /v1/evidence-records/{run}`) and requires a record of this authorization
   under this tool. Only a confirmed record settles the outcome; the reservation is not changed, and a `duplicate_commit` event is
   appended. The executor refuses with `already_committed`. It never performs on this path.
4. Recovery of a reservation re-commits, then: on NEW, it records and performs; on ALREADY, it performs **only** if this executor's own
   history has `commit_recorded` for the authorization **and** the read-back confirms it. Otherwise it settles as above. A host whose
   history has no such record never performs on a duplicate (a commit made by another host is never a reason to perform here).
5. UNKNOWN never performs.

## At most once, and not exactly once

- **At most once (claimed):** the executor performs only after a NEW commit it recorded (or the resumption of that same recorded
  commit). A duplicate from Core, on any host, never causes a second side effect from this executor. Concurrent attempts on one host
  perform at most once (`test_concurrent_attempts_with_one_authorization_perform_at_most_once`).
- **Exactly once (not claimed):** a side effect that ran and then lost its receipt is not repeated, but nothing here makes an external
  system apply it once. If the process stops after the side effect starts and before the receipt is stored, the outcome is unknown and
  reconciled, never re-run. An external target that must apply each operation exactly once needs its own idempotency, keyed by
  `execution_key` (derived from the authorization id, stable across retries). That guarantee exists only where the target honours the key.

## Evidence (tests)

- `python/tests/test_commit_semantics_regression.py` (31): classification of Core's answers; a duplicate alone never performs, on a
  host that never committed; an unconfirmed duplicate (record absent or unreachable) never performs; sequential retry after a commit
  performs nothing again; a lost response performs nothing until a NEW commit; an interruption after this executor's own commit resumes
  once after the record confirms it; an interruption after the side effect started is never repeated; a duplicate reaching recovery on a
  host without the commit does not resume; concurrent duplicate answers never cause a second side effect; the record read-back is
  parsed from Core's records; a failure to record a NEW commit performs nothing.
- `python/tests/test_pg_multihost_hybrid.py` (6): three real Core processes on one deployment. One approval is consumed once across hosts;
  a concurrent race across hosts authorizes exactly one; a host killed mid-flight leaves at most one promotion; a retry on another
  host performs nothing; a changed payload on a retry is refused; a revoked approval stays revoked after a duplicate.
- `python/tests/test_executor_lifecycle.py`, `test_trusted_executor_hybrid.py`, `test_key_rotation_regressions.py`: existing crash,
  recovery and at-most-once tests, kept; the history expectation now includes `commit_recorded`.

## Mutation evidence

An AST mutation sweep of the commit path (`core.py`: commit_outcome, commit, committed_record; `executor.py`: _check_epoch,
_settle_duplicate, _record_new_commit, _commit) ran 51 single changes: 51 caught, 0 missed, after the first sweep found 19 survivors that
were closed by tests (the read-back parsing, the success rule, the duplicate code rule, the refusal code, and the record failure).
The sweep tool is not part of the repository.
