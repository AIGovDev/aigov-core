# CLI reference

The `aigov` command is shipped with the **`aigov-py`** Python package in this repository (`python/pyproject.toml`, implementation `python/aigov_py/cli.py`). Install from PyPI (pin the version in CI to match your action pin):

```bash
python -m pip install "aigov-py==0.2.1"
```

Run `aigov --help` and `aigov <command> --help` for the exact flags for your installed version.

```docs
preset: cli-catalog
```

## Global flags (root parser)

| Flag | Env / config | Purpose |
|------|----------------|--------|
| `--version` / `-V` | — | Print package version and exit. |
| `--config` | `.aigov/config.json` or `AIGOV_CONFIG` | Path to JSON config. |
| `--audit-base-url` | `AIGOV_AUDIT_BASE_URL` (and config) | Audit HTTP base URL. |
| `--api-key` | `AIGOV_API_KEY` (and config) | Bearer token for gated audit routes. |
| `--project` | `AIGOV_PROJECT` / `X_AIGOV_PROJECT` | Sets `X-AIGov-Project` header (**metadata only**; does not select tenant). |
| `--timeout` | `AIGOV_TIMEOUT_SEC` (default 30) | HTTP timeout in seconds. |
| `--compact-json` | — | Single-line JSON for selected commands (for example `compliance-summary`). |

## Exit codes (`python/aigov_py/cli_exit.py`)

| Code | Constant | Meaning |
|------|----------|---------|
| 0 | `EX_OK` | Success. For `aigov check` / `verify-evidence-pack`, success implies **VALID** verdict when checking verdict. |
| 1 | `EX_ERR` | Transport, HTTP failure, parse failure, digest/export mismatch, or unexpected error. |
| 2 | `EX_INVALID` | Compliance verdict **INVALID**. |
| 3 | `EX_BLOCKED` | Compliance verdict **BLOCKED**. |
| 4 | `EX_USAGE` | CLI usage error (including argparse errors). |

**Note:** `aigov check` help text documents exit **4** as “usage”; infrastructure failures use exit **1** (see parser docstrings in `cli.py`).

## `aigov check`

Queries **`GET /compliance-summary`** for the run and exits **0** only if the verdict is **`VALID`**.

- **Positional or `--run-id`:** run UUID (also `AIGOV_RUN_ID` / `RUN_ID`).
- **`--verify-artifacts <dir>`:** After verdict check, require `evidence_digest_manifest.json` under `dir` to match hosted **`GET /bundle-hash`** (artefact continuity).

Does **not** alone prove full CI artefact binding; for release gates prefer **`verify-evidence-pack`** (and the composite GitHub Action). See [`github-action.md`](github-action.md).

## `aigov verify-evidence-pack`

Hosted gate for CI artefacts:

- Requires **`--path <dir>`** with `evidence_digest_manifest.json` and `<run_id>.json`.
- Compares manifest digest to hosted **`GET /bundle-hash`** (`events_content_sha256`).
- **`--require-export`:** fail if **`GET /api/export/:run_id`** cross-check cannot be performed or disagrees with `/bundle-hash`.
- **`--artifact-file`:** optional on-disk promoted model file; verifies SHA256 against bundle payload when provided.

## Evidence pack generation

| Command | Purpose |
|---------|---------|
| `aigov evidence-pack init` | Writes `<run_id>.json` and `evidence_digest_manifest.json` under `--out` (default `evidence_pack/`). `--run-id` optional (CI-deterministic on GitHub Actions; else UUID). `--force` to overwrite. |

Related:

- **`aigov submit-evidence-pack`** — POST every event from `<dir>/<run_id>.json` to **`POST /evidence`**.
- **`aigov preflight`** — Local validation and optional `--with-submit` against the audit service (see `--help`).

## Configured operator doctor

The opt-in `aigov doctor --config operator.toml` reports configuration,
Core health, and the exact build revision as separate JSON fields. A minimal
`operator.toml` contains:

```toml
[core]
base_url = "http://127.0.0.1:8088"
expected_build_revision = "0f3ed34cda21f2084b56ab846a5b38d54cbaf74a"
```

Replace the example revision with the full lowercase Git SHA expected for your
Core deployment. Use an HTTPS origin for remote Core, or HTTP on loopback.
The probe reads only `/health`, does not follow redirects or use proxy
environment settings, and never prints credentials or response bodies.

The default mode does not contact PostgreSQL. With
`aigov doctor --config operator.toml --probe-postgres`, install `psql` and
select the intended database with protected libpq settings (such as
`PGSERVICE` and `PGPASSFILE`). It attempts only a read-only `SELECT 1` with
bounded connect, statement, and process timeouts and reports the status
separately. This verifies the database selected by libpq, not that Core itself
uses the same database, nor schema compatibility or write access.

| Field | Example outcomes |
| ------ | ---------------- |
| `config` | `OK`, `INVALID` (no network checks attempted) |
| `core_health` | `OK`, `UNREACHABLE`, `HTTP_ERROR`, `UNHEALTHY`, `INVALID_RESPONSE` |
| `build_revision` | `OK`, `MISMATCH`, `UNKNOWN` |
| `database` | `NOT_PROBED`, `OK`, `CLIENT_UNAVAILABLE`, `CONNECTION_FAILED`, `PROBE_FAILED`, `TIMEOUT` |

Exit codes: 0 if all selected checks pass, 1 for an unsuccessful probe or
revision mismatch, 4 for invalid configuration or command usage. The old
`doctor` forms without `--config` still delegate to the deprecated
`preflight` alias. Legacy mode flags cannot be combined with configured mode.

## Report generation

| Command | Purpose |
|---------|---------|
| `aigov report` | Renders `docs/reports/<run_id>.md` from evidence / bundle inputs (see `aigov report --help`). |

## Other documented customer paths (non-exhaustive)

The CLI exposes additional subcommands (`init`, `export-run`, `compliance-summary`, `usage`, `discovery`, `policy`, `standards`, …). Only document commands you use; this page lists those explicitly tied to public docs and CI gates in this repository.

## CI integration

- Composite action and pins: [`github-action.md`](github-action.md)
- Artefact-bound gate: `submit-evidence-pack` then `verify-evidence-pack` with **`--require-export`** by default in the published action.

## Related

- Quickstart: [`customer-quickstart.md`](customer-quickstart.md), [`quickstart-5min.md`](quickstart-5min.md)
- Hosted deployment: [`hosted-backend-deployment.md`](hosted-backend-deployment.md)
- HTTP contract: [`api-reference.md`](api-reference.md)
