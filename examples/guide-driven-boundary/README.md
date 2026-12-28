# Guide-Driven Tool Framework / AIGov boundary experiment

A synthetic reservation adapter runs the upstream registered Guide inside
AIGov's trusted executor. Core issues real signed authorizations, and the
executor verifies them and records receipts. The Guide retains its own
reservation conflict check. A separate SQLite readback checks actual rows.

## Reproduce

Tested with AIGov Core commit ac8b394b7178cb7d1b7b0ada2a42264064c27c8b and
Guide commit 96ece3a063e1c5a72384f4b4c0648ea289e9ee69.
Use Python 3.11+, Rust compatible with rust/Cargo.toml, and a disposable
local PostgreSQL instance. The database is migrated by Core on startup.
Never point this test at a production database. The harness creates temporary
keys and a temporary ledger directory and launches Core on loopback.

From a checkout of AIGov Core, install Python dependencies in a virtual
environment and build the binary. Clone the Guide separately and check out
the pinned revision above. The harness imports its code directly.

    python -m pip install requests PyNaCl PyYAML
    cargo build --locked --manifest-path rust/Cargo.toml --bin aigov_audit
    AIGOV_ROOT="$PWD" GUIDE_ROOT=/path/to/guide-driven-tool-framework \
      CORE_BINARY="$PWD/rust/target/debug/aigov_audit" \
      TEST_DATABASE_URL=postgres://USER@127.0.0.1:5432/DISPOSABLE_DB \
      python examples/guide-driven-boundary/run.py

Run without Python optimization, since the harness uses assertions. The local
PostgreSQL database must be writable and dedicated to the experiment.

## Observations

The recorded run checked five cases against the real Core and SDK.

- Changed arguments were refused before dispatch, with zero reservation rows.
- A fresh approved request produced one reservation and a recorded receipt.
- Replaying the authorization was refused without another performer call.
- A rejected approval produced DENY and no additional performer call.
- An approved request for the occupied slot reached the Guide, which returned
  CONFLICT. A blocked receipt was recorded and the original row remained.

Core verification passed for all three runs. Receipt counts were 1, 0 and 1
for the successful, denied and conflicting runs respectively. See results.json.

## Scope

The approver is a synthetic test identity. This is a local compatibility
experiment, not a production integration, independent security review or
claim of a new security guarantee. The upstream Guide already checks its
own rules. AIGov adds a separately signed execution boundary in this fixture.
No claim is made about distributed atomicity or remote side effects.
