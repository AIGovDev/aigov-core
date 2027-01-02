# Model-promotion authorization quickstart (supported lifecycle)

This is the canonical quickstart for the supported hybrid authorization lifecycle. It runs a real AIGov Core on PostgreSQL and shows the
`model_promoted` flow end to end:

1. A human approver signs an approval for one promotion, through the identity gateway.
2. The agent asks Core for a hybrid authorization for that approved promotion.
3. The executor verifies Core's signed authorization and performs the promotion once.
4. A replay of the same authorization is refused, and a consumed approval authorizes nothing more (`APPROVAL_ALREADY_CONSUMED`).

Nothing is performed unless Core authorizes it. The promotion itself is a local recording here; a deployment performs it in its registry.

## Run it

Prerequisites: Rust (cargo) and Python 3.12, and a local, disposable PostgreSQL server that you can administer. The run creates one database
and drops it. No cloud account, API key, model download or paid service is used.

```bash
AIGOV_QS_PG_ADMIN_URL=postgres://<user>@127.0.0.1:<port>/postgres ./quickstart.sh
```

`quickstart.sh` builds `aigov_audit` from this repository with `--locked`, installs the SDK from a copy of `python/` into a fresh
virtual environment, and runs `run.py`. Set `AIGOV_QS_PYTHON` to a Python 3.12 if your default `python3` cannot create a venv.
Set `AIGOV_QS_WORK` to keep the venv and the SDK copy. The exit status is 0 only when all checks pass.

To run the script against a Core binary you built yourself: `AIGOV_CORE_BIN=<path> AIGOV_QS_PG_ADMIN_URL=<url> python3 run.py`.

## What is and is not here

- `gateway_stand_in.py` is demonstration material. It holds the gateway key so the quickstart can run without an identity provider.
  The SDK never signs an identity assertion, so this signer is kept out of it on purpose.
- The PostgreSQL trust anchor and the trust manifest are set up by `aigov_py.trusted` when the run starts Core. They are not configured by hand.
- The historical generic-write examples (for example `examples/authorization-quickstart`) are retired. They are not migrated here.

See `VALIDATION.md` for the recorded runs and their exit codes.
