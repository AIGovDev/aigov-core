# AIGov Core and Hugging Face integrations

## Reproducible smolagents trusted-execution demonstration

This Core-backed example uses the real `smolagents.ToolCallingAgent`, AIGov Core authorization service, and a separate executor. A deterministic local `ScriptedModel` provides reproducible tool proposals without network calls, model downloads, or an inference API. The registered performer is an in-process synthetic callback, so the example does not issue a real refund or other external business effect.

The run demonstrates:

1. A registered read tool is allowed.
2. A write proposal waits for human approval and does not execute.
3. An approved call with changed arguments is refused.
4. The exact approved arguments execute once and produce a receipt.
5. A replay is refused.
6. Core verifies the evidence chain and the offline authorization checks using the public key provisioned by the local harness.

### Prerequisites and one-command run

Install Rust, Python 3.11+, Docker Compose, and the repository. Start the local PostgreSQL service, build the Core binary, and install the optional adapter:

```sh
docker compose up -d db
cargo build --manifest-path rust/Cargo.toml --release --bin aigov_audit
python -m pip install -e "./python[agent-reference,runs-postgres]"
```

With those prerequisites ready, run the complete governance scenario in one command:

```sh
python examples/integrations/huggingface/smolagents_live.py \
  --binary ./rust/target/release/aigov_audit \
  --database-url "${AIGOV_DEMO_DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:5432/aigov}" \
  --output-dir /tmp/aigov-smolagents-demo
```

The command starts an isolated Core process against that PostgreSQL database and writes `execution-trace.json` plus `audit-export.json` to the output directory. The CI job runs this same script against a release Core and uploads the synthetic outputs as the `smolagents-trusted-execution-demo` artifact.

To inspect the ticket store independently of the JSON trace, add `--keep-evidence`
to the command above and use a fresh output directory for each run. After a successful
run, `ticket-evidence/` contains four SQLite snapshots. For example, with the
SQLite CLI installed:

```sh
for db in /tmp/aigov-smolagents-demo/ticket-evidence/*.sqlite; do
  printf '%s: ' "${db##*/}"
  sqlite3 -readonly "$db" "SELECT state, (SELECT count(*) FROM effects) FROM ticket WHERE id = 'T-17';"
done
```

Expect `pending|0`, `pending|0`, `resolved|1`, `resolved|1` for the
initial, denied, approved and approved-no-op checkpoints. The last three
differences in cumulative effects are **0, 1, 0**. Without the flag the demo
does not retain SQLite snapshots. The snapshots are local, unsigned synthetic
fixture data, not proof of a real action or part of Core's signed audit export.

To render a 32-second GIF from the trace produced by that actual run, install the optional media dependency and run:

```sh
python -m pip install -r examples/integrations/huggingface/requirements-demo-media.txt
python scripts/render_smolagents_demo_gif.py \
  /tmp/aigov-smolagents-demo/execution-trace.json \
  docs/demo/smolagents-trusted-execution.gif
```

The GIF renderer consumes the recorded decisions and verification results; it does not manufacture policy outcomes or run an agent. The committed clip is generated from a successful Core-backed integration run.

### Offline verification

To independently verify a generated trace and audit export offline, provide the expected authorization key from a separately trusted channel and the expected executor audience:

```sh
python scripts/verify_smolagents_demo.py \
  --trace /tmp/aigov-smolagents-demo/execution-trace.json \
  --audit-export /tmp/aigov-smolagents-demo/audit-export.json \
  --trusted-public-key "$AIGOV_DEMO_TRUSTED_PUBLIC_KEY" \
  --expected-audience executor:smol
```

The trace includes the public key and signed authorizations so the verifier can check the signature, run/audience scope, receipt binding, replay uniqueness, and exported events digest without contacting Core. The key embedded in the trace is not a trust anchor by itself; compare it to a key obtained through a separately trusted channel. The CI job exercises the same verifier using the public key provisioned by its local harness.


### Inspect the result

The run also writes three `ticket_controls` rows for synthetic ticket T-17. From the repository root, after running the demo above, inspect those rows with `jq`:

```sh
jq '.ticket_controls' /tmp/aigov-smolagents-demo/execution-trace.json
```

| Case | Before | After | Committed state changes |
| --- | --- | --- | ---: |
| `denied` | `pending` | `pending` | 0 |
| `approved` | `pending` | `resolved` | 1 |
| `approved_noop` | `resolved` | `resolved` | 0 |

Two approved calls yielded one state change. The demo reads SQLite before and after each call, separately from the adapter verdict. The command displays the fixture's recorded observations; it does not rerun those reads or inspect a retained SQLite database. For provenance and evidence limits, see the [auditor note](../../../docs/demo/smolagents-auditor-note.md).

### Trust assumptions and limitations

- The example exercises the actual Core authorization and executor path; the model is deterministic test code, not a live LLM.
- The executor receives the authorization verification public key from the local test harness. An independent deployment must pin its expected trust root through a separately trusted channel.
- Only calls routed through registered wrappers are governed. Unwrapped shell, arbitrary Python, or another tool interface can bypass the adapter.
- The callback records an in-process test effect. It does not prove a real-world external action occurred.
- A valid chain check establishes internal consistency for the supplied chain and trusted head; it does not establish signer identity or legal compliance.

For the adapter boundary and version limits, see [the smolagents integration guide](../../../docs/integrations/smolagents-trusted-execution.md). For the static browser viewer, see [the public evidence Space](https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer).

### Reproduction notes and troubleshooting

Independent reproduction on 2026-12-30 at `staging` revision
`e13fb53eb12751369478a26f28796415ce0f73ee`, in a minimal Linux x86-64
container with Python 3.12.3, no Docker, no preinstalled Rust/Cargo, no
PostgreSQL, and no OpenSSL development headers. The run used PostgreSQL 16.2
on `127.0.0.1:5432`, Rust/Cargo 1.101.0 built from source,
`smolagents==1.26.1`, `psycopg==3.3.11`, and `aigov-py==0.4.0rc1` installed
editable from `./python`.

Setup friction and workarounds observed:

- **Editable install fails on managed system Python (PEP 668).** Running
  `python -m pip install -e "./python[agent-reference,runs-postgres]"` with
  the system interpreter failed with `error: externally-managed-environment`.
  Creating a virtual environment first worked:
  `python3 -m venv .venv && . .venv/bin/activate`, then re-running the
  install. Running `pytest` directly from `python/` without installing the
  package first failed with `ModuleNotFoundError: No module named 'requests'`;
  install `./python` and `pytest` first.
- **Docker is not required if a local PostgreSQL database is available.**
  `docker compose up -d db` failed with `docker: command not found`. We used a
  temporary local PostgreSQL 16.2 server listening on `127.0.0.1:5432`,
  created a fresh `aigov_repro` database, and passed
  `--database-url "postgresql://postgres@127.0.0.1:5432/aigov_repro"`. The
  helper used for the temporary server bound only to a Unix socket by default;
  `listen_addresses = '127.0.0.1'` was needed for the TCP URL.
- **Use a fresh database for each run.** A second run of `smolagents_live.py`
  against a database that already held the first run's state failed at Core
  startup with `Core exited early with status 1`. Creating a fresh database
  fixed it. Use a fresh database as well as a fresh `--output-dir`.
- **The Rust build needs OpenSSL development files.** On the minimal image
  `cargo build --manifest-path rust/Cargo.toml --release --bin aigov_audit`
  failed in `openssl-sys v0.9.118`: `Could not find directory of OpenSSL
  installation` / `Package openssl was not found in the pkg-config search
  path`. Installing the distribution's `libssl-dev` and `pkg-config` packages
  is the normal fix. In this environment an OpenSSL 4.1.1 installation was
  supplied instead with `OPENSSL_DIR`, `PKG_CONFIG_PATH`, and
  `LD_LIBRARY_PATH`; the release binary then built in 3m 00s.
- **Cleanup assumes a `docker` executable even in binary mode.** After the
  scenario completed and printed `Demo evidence written to ...`, cleanup
  raised `FileNotFoundError: [Errno 2] No such file or directory: 'docker'`
  from `aigov_py.trusted.launch.stop()`, which calls `_docker_ok()`
  unconditionally. The Core process was left running and had to be stopped
  manually. Putting a small non-zero-exit `docker` stub on `PATH` avoided the
  exception and let cleanup stop the local Core process:
  `PATH=/tmp/no-docker-bin:$PATH` with `/tmp/no-docker-bin/docker` containing
  `#!/bin/sh` and `exit 1`. Making `stop()` tolerate the absence of Docker in
  binary mode is a good small follow-up change.
- **Version drift noticed.** The `agent-reference` extra in
  `python/pyproject.toml` pins `smolagents==1.26.1`, while the `Validate
  smolagents against release Core` step in
  `.github/workflows/agent-reference.yml` installs `smolagents==1.26.0`. This
  reproduction used 1.26.1 as installed by the extra; the pins should be
  aligned in a follow-up.

Verified outcomes in this environment:

- `cd python && python -m pytest tests/test_huggingface_provenance.py
  tests/test_smolagents_adapter.py -q` passed: **26 passed** (also from a
  fresh venv after the editable install above).
- With a fresh database and a `docker` stub on `PATH`, the documented
  `smolagents_live.py` command ran to completion with exit code 0. It printed
  the expected decisions: read allowed; write proposal awaited approval;
  modified arguments denied; exact approved arguments allowed with a receipt;
  replay denied; all three ticket controls matched. It wrote
  `execution-trace.json`, `audit-export.json`, and four SQLite checkpoints
  (`00-initial.sqlite`, `01-denied.sqlite`, `02-approved.sqlite`,
  `03-approved_noop.sqlite`). Each checkpoint passed `PRAGMA integrity_check`
  and showed `pending/0`, `pending/0`, `resolved/1`, `resolved/1` for `T-17`.
- Independent offline verification of the generated trace and export passed:
  running `scripts/verify_smolagents_demo.py` with the public key provisioned
  in the run's local harness (read from the trace, matching the CI step) and
  `--expected-audience executor:smol` exited 0, reported 15 `PASS` checks
  (including a continuous 16-record log chain, 4 signed authorizations bound
  to ledger records, and 4 receipts each matching one authorization), and
  ended with `Offline demo verification: all checks passed.`

Not run in this environment:

- The Docker Compose database and container path; no Docker daemon was
  available.
- A prebuilt release binary; Core was built from source at the revision above.
- The CPU evaluation demo (`evaluation_demo.py`), live Hugging Face Hub
  provenance example, and GIF renderer; their additional dependencies (for
  example `torch`, `transformers`, media packages) and live Hub access were
  not used. The offline provenance tests did pass.
- The full repository test suite and GitHub-hosted CI checks; only the two
  focused test files above were run locally.
- Real model inference or external side effects; the example is synthetic and
  deterministic by design.

---

# Hugging Face Hub provenance

From the repository root, install the Python SDK and optional Hub client:

```sh
python -m pip install -e ./python huggingface_hub
```

```python
from huggingface_hub import hf_hub_download
from aigov_py.huggingface_provenance import (
    capture_hub_provenance, manifest_digest, verify_artifact,
)

manifest = capture_hub_provenance("openai-community/gpt2", ["config.json"], token=False)
anchor = manifest_digest(manifest)
# In production, retain the anchor in a separately trusted evidence store.
path = hf_hub_download(manifest["repo_id"], "config.json",
                       revision=manifest["commit"], token=False)
assert verify_artifact(manifest, "config.json", path,
                       expected_manifest_sha256=anchor)
```

The example hashes selected bytes without executing model code. The revision is
resolved before downloading. For datasets pass repo_type="dataset"; for private
repositories use the Hub client's authentication mechanism. Do not publish private
repository identifiers or manifests without authorization.

The manifest records source-reported license metadata separately from local
hashes. It is not a publisher signature, complete repository inventory, proof
of training provenance, or a runtime authorization decision. A digest computed
from an untrusted manifest at verification time provides no independent trust.
This example does not automatically submit evidence to Core.

Run offline tests:

```sh
cd python
python -m pytest tests/test_huggingface_provenance.py -q
```

Submit feature changes to `staging` before promotion to `main`.

## CPU evaluation demonstration (experimental)

```sh
python -m pip install -e ./python -r examples/integrations/huggingface/requirements-demo.txt
REVISION=$(python -c 'from huggingface_hub import HfApi; print(HfApi().model_info("hf-internal-testing/tiny-random-bert", token=False).sha)')
python examples/integrations/huggingface/evaluation_demo.py --revision "$REVISION"
```

The demo uses a tiny random BERT model and synthetic labels. It pins the resolved
Hub revision for that run, checks selected safetensors and tokenizer files, runs
CPU inference and a local Evaluate metric, then detects a modified metric record.
The model is not a quality benchmark. Direct demo dependencies are pinned; transitive dependencies are not locked.
Save REVISION and reuse it for subsequent runs. The in-memory anchor demonstrates integrity only; an
independent verifier must obtain its anchor through a trusted channel. The toy
policy is a reference, not an enforced policy. Live execution is pending validation.
