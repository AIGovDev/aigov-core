# Five-minute agent authorization quickstart (Linux x86-64)

Permission is all you need.

A synthetic support agent proposes an action to resolve a ticket. A simulated reviewer
uses a distinct Core credential, then the real Core runtime authorizes or refuses the
action. The SDK executor verifies Core's signed authorization before invoking a
local SQLite performer. A separate read-only SQLite connection counts committed
effects; Core records execution receipts separately.

## Run locally

Prerequisites: Linux x86-64 compatible with the Ubuntu 24.04 CI build, Python 3.12
with venv/pip, PostgreSQL 17 binaries (tested 17.12), and the pinned prebuilt Core
artifact. No Docker, cloud account, API key, model download, or external business
system is involved in the runtime. Installing pinned SDK dependencies uses PyPI.

1. Download the `reproducible-one` build from the
   [verified Core CI run](https://github.com/AIGovDev/aigov-core/actions/runs/51625865546)
   (GitHub sign-in may be necessary) and unzip it into `./core-build`.
   Make the binary executable with `chmod +x core-build/aigov_audit`.
   The build is from [Core b5c898ec](https://github.com/AIGovDev/aigov-core/tree/b5c898ec5218e21e39a0e42031c149a6f3a33e9d).
   The CI artifact expires January 23, 2027; a permanent, publicly downloadable
   release artifact is not yet available. The [build recipe](https://github.com/AIGovDev/aigov-core/blob/b5c898ec5218e21e39a0e42031c149a6f3a33e9d/.github/workflows/independent-reproducible-build.yml)
   documents how to reproduce it. This quickstart requires matching artifact hashes;
   it does not accept a differently built binary or wheel.

2. From the repository root, run:

   ```bash
   bash examples/authorization-quickstart/quickstart.sh ./core-build "$(pg_config --bindir)"
   ```

   If PostgreSQL was installed in a relocated directory, pass its share directory
   as a third argument. The script checks the hashes of both artifacts, creates
   a fresh isolated virtual environment, installs the wheel and constrained
   dependencies, initializes a fresh password-protected PostgreSQL cluster,
   runs Core and the four scenarios, verifies evidence, and shuts the processes
   down. It never accepts a database URL or uses an existing database; both
   servers bind only to dynamically selected localhost ports. All test data,
   credentials and processes are disposable.

## Expected output

| Scenario | Core / client decision | Executed | Receipt | Independently observed effects |
|---|---|---:|---:|---:|
| Reviewer rejects | DENY | no | no | 0 |
| Reviewer approves | ALLOW | yes | yes | 1 |
| Reviewer approves already resolved ticket | ALLOW | yes | yes | 0 |
| Core unavailable (unreachable local endpoint) | INDETERMINATE | no | no | 0 |

The final line must report four scenarios, 22 evidence checks and status PASS
for the pinned build. Any unexpected result fails the script rather than silently
continuing. The no-op shows why an execution receipt is not itself proof of a
state change.

## Scope and limits

This reference is a deterministic scripted integration, not live LLM inference,
a production security guarantee, a benchmark of competing products or proof
of externally authenticated real-world effects. The reviewer is a simulated
fixture under its own principal. Only calls routed through the executor are
governed. The failure case substitutes a deliberately unreachable loopback
endpoint; it does not stop or partition a production service. Read-only SQLite
observation is independent of the performer return value, not of the entire
test host.

The five-minute target covers preparing a clean Python environment and running
the example **after** Python, PostgreSQL and the pinned artifact are available.
It excludes toolchain installation, downloading the build artifact, and building
Core from source. See [validation](VALIDATION.md) for measured wall time.
For the existing evidence-lifecycle demo (Docker Compose and BLOCKED projection),
see [the runtime quickstart](../../docs/quickstart-5min.md).
