# Validation record: model-promotion quickstart

Status: the quickstart runs green against a real Core on PostgreSQL, on the commit below. Every result is from a log kept in the validation
scratchpad; the commands are exact.

- Core and SDK source: repository commit `27c3bfcc` (the legacy-issuance removal). The quickstart's files were added after it.
- Command: `AIGOV_QS_PYTHON=/Library/Frameworks/Python.framework/Versions/Current/bin/python3 AIGOV_QS_PG_ADMIN_URL=postgres://aigov_test@127.0.0.1:55432/postgres AIGOV_QS_WORK=<empty dir> ./quickstart.sh`
- Environment: macOS (Darwin 25.2), Python 3.12 from python.org, PostgreSQL 16.14 (Homebrew, a throwaway cluster on 127.0.0.1:55432), Rust 1.101.0.
- Build: `cargo build --release --locked --bin aigov_audit` (Core), then a fresh venv with the SDK installed from a copy of `python/[pqc]`.
- Result: exit 0.

| Check | Result |
|---|---|
| authorized and performed once | PASS |
| executor verifies Core's signed authorization | PASS |
| a replay of the same authorization is refused | PASS |
| the consumed approval authorizes nothing more (APPROVAL_ALREADY_CONSUMED) | PASS |

`4/4 checks passed; performed=['mv-quickstart']`

Not validated here: a Linux x86-64 run, and the CI build path (the hosted CI is not available to this repository at present). Those runs
are needed before the quickstart is called portable.

Recorded log: `validation-logs/quickstart-run-27c3bfcc.log` (exit 0). The log is the output of the command above, including the build and the pip notices.
