# AIGov operations starter

Small, local-first operator checks for AIGov Core. The fixtures are synthetic
and contain no usable service credentials. This directory does not install a
cluster, set retention on a server, change roles, or replace a runtime backup.

Run commands from the repository root unless told otherwise:

```sh
OPS=examples/operations-starter
python3 "$OPS/test_ops.py" -v
```

## 21 · Diagnose configuration, health and database connectivity

```sh
python3 "$OPS/ops.py" doctor "$OPS/fixtures/config.toml"
```

Replace the example revision and URL in a private copy of the TOML. The probe
checks a Core health response and compares the build revision to the exact
expected commit. It allows plain HTTP only on loopback and follows no redirects.
It does not print the URL, secrets, or upstream error bodies. To explicitly
check a PostgreSQL service, configure libpq using your protected
`PGSERVICE`/`PGPASSFILE` settings and append `--probe-postgres`; the only
query is a time-limited, read-only `SELECT 1`. Without it, database status is
`NOT_PROBED`. Exit codes: 0 all selected checks pass, 1 probe failed, 2 invalid
configuration/input.

## 22 · Build a wheelhouse and install without an index

On a connected build machine using the same OS, CPU and Python minor version
as the target, with `uv`, Git and pip installed:

```sh
sh "$OPS/build-wheelhouse.sh" "$PWD/aigov-wheelhouse"
```

The builder uses `python/uv.lock` with frozen dependency export, downloads
only wheels with pinned hashes, builds the Core wheel and writes a sorted
SHA-256 inventory, Core commit and platform metadata. It fails instead of
substituting an sdist if a target wheel is missing. Build tools and their
bootstrap trust remain part of the build machine's responsibility. The SHA
inventory is a transport check, not a publisher signature: authenticate the
inventory digest separately and transfer the directory through an approved
channel. A different target platform needs its own build.

On the disconnected machine, after validating that independent digest:

```sh
WHEELHOUSE=/path/to/aigov-wheelhouse
python3 "$WHEELHOUSE/ops.py" verify-transfer "$WHEELHOUSE"
python3 -m venv ./aigov-venv
./aigov-venv/bin/python -m pip --disable-pip-version-check install \
  --no-index --find-links "$WHEELHOUSE/wheels" --require-hashes -r "$WHEELHOUSE/requirements.txt"
./aigov-venv/bin/python -m pip --disable-pip-version-check install \
  --no-index --no-deps "$WHEELHOUSE"/wheels/aigov_py-*.whl
./aigov-venv/bin/aigov --help
```

## 23 · Exercise a restore into a fresh synthetic instance

The `test_synthetic_restore_to_fresh_instance` test archives a two-record
SQLite fixture, removes its source, restores to a fresh destination and
checks the records. It refuses to overwrite an existing DB. This is a
synthetic SQLite example, not a live Core ledger or PostgreSQL restore.
For a real instance use [Core backup/recovery](../../docs/backup-and-recovery.md),
including ledger and database snapshots, readiness, and verified replay.

## 24 · Verify an export across versions before upgrading

```sh
sh "$OPS/check-export-compatibility.sh" \
  /path/to/old/aigov /path/to/new/aigov /path/to/historical.json /path/to/trusted-keys.json
```

This checks that two verifiers both accept the same signed export and agree on
run ID, format, verdict and digests. It is not a database migration check.
Two public refs inspected: `v0.2.0-core-runtime-foundation` (commit
`bd4c4214d30c810f7b9815640d1a94ca93509954`) does not expose
`verify-audit-export`; `v0.3.0-core-replay-operations` (commit
`15472594da57da715785c1e812a1716d0b512829`) does. Do not claim signed-export
cross-version verification for that pair or mark an upgrade complete based on
this script. For a live release rehearsal, snapshot a disposable baseline,
start old then new builds on the same restored state per the
[runtime guide](../../docs/runtime-operations.md#rolling-upgrades), check
`/ready`, and compare independent verification of the known exports.

## 25 · Render the existing chart with private defaults

```sh
helm lint deployments/helm/aigov-core \
  -f "$OPS/helm/private-values.yaml" -f "$OPS/helm/render-only-fixture.yaml"
helm template test deployments/helm/aigov-core \
  -f "$OPS/helm/private-values.yaml" -f "$OPS/helm/render-only-fixture.yaml"
```

The overlay renders a single replica, RWO data and a ClusterIP service, with
no public Ingress. Do not install with the render fixture: its values are
public and intentionally not valid production configuration. For any future
installation use a private, approved image with an immutable tag, a
separately supplied and approved secret configuration, and the cluster's
network policy. ClusterIP is not equivalent to restricting the service to one
namespace; this overlay does not set network policy. No cluster was contacted.

## 26–28 · Retention, permissions and troubleshooting

```sh
python3 "$OPS/ops.py" retention "$OPS/fixtures/config.toml"
python3 "$OPS/ops.py" permissions "$OPS/fixtures/grants.json"
```

- **26:** example TOML declares operational logs and audit evidence separately;
  values are example operator choices, not legal requirements. The helper
  validates positive whole days and rejects evidence retention shorter than
  log retention. It never schedules deletion or alters storage.
  The separate [YAML retention fixture](fixtures/retention.yaml) contains the
  same choices without Core health settings. To validate it, use an environment
  with the optional `PyYAML` library and run:

  ```sh
  python3 "$OPS/ops.py" retention "$OPS/fixtures/retention.yaml"
  ```

  The YAML output must match the TOML command above: 14 days for operational
  logs and 365 days for audit evidence. The YAML validator rejects duplicate
  keys, malformed documents, and files over 16 KiB. Existing TOML validation
  and `doctor` still need only the Python standard library. The retention
  helper does not apply either file to a deployment.
- **27:** the report accepts an explicitly scoped list of grants, not raw API
  key mappings. An administrator can export approved identity/role/scope rows
  from their access system and check the report for duplicate or malformed
  entries. This does not discover live permissions or certify least privilege.
- **28:** [English and German troubleshooting](troubleshooting.md).

## 29 · Transfer a complete operator-supplied export set

1. Obtain the intended exports using the documented
   [runtime export endpoint](../../docs/api-reference.md) in your authorized
   environment and place the signed outputs and their attachments in a stable,
   private directory. Do not include private keys, credentials, or unrelated
   tenant data. The helper copies all regular files passed to it; it does not
   enumerate what Core holds, so select the scope and reconcile run IDs before
   transfer.
2. Run `python3 "$OPS/ops.py" collect /private/source /private/new-transfer`
   to preserve paths and add a SHA-256 inventory. The destination must be
   new. Authenticate the manifest digest through a separate trusted channel.
3. On the offline machine run
   `python3 "$OPS/ops.py" verify-transfer /private/new-transfer` then verify
   the evidence, not just its transit: for signed JSON use
   `aigov verify-audit-export --path FILE` with
   `AIGOV_POLICY_TRUST_ED25519_JSON` populated from independently trusted keys;
   for a signed archive use the
   [Rust offline bundle verifier](../../docs/signed-audit-export-verifier.md).
   A pass does not prove a real-world action, customer export completeness
   outside the selected source, or legal compliance.

## 30 · Metering units (not a price list)

| Unit | What is counted | Avoid double-counting |
|---|---|---|
| Governed workflow | One declared workflow identifier in an included scope | Changes to code or version do not create a second workflow if the contract keeps the same identifier |
| Verification | One completed evaluation of a uniquely identified evidence input against one defined context | Retries of the same idempotency key count once; define whether rejection is billable in the contract |
| Environment | One distinct customer environment named in scope, such as staging or prod | One environment may contain multiple workflows; do not silently include test sandboxes |
| Storage | Average retained GiB in the monthly window, calculated from byte-time | List whether replicas/backup bytes are included before quoting |
| Integration setup | One named integration delivered with written acceptance criteria | Separate one-off setup and recurring support; no rates assumed |

Publish actual pricing only after commercial review; do not imply additional
fees, minimums, or SLA until approved.
