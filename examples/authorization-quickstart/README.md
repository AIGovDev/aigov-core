> **RETIRED: historical artifact, not a supported quickstart.** This example used the generic-write and legacy approval path, which
> Core refuses under the hybrid authorization contract (`run.py` stops before doing anything). It is kept unchanged as a record of the
> earlier contract, and it is not migrated. The supported quickstart is [`../model-promotion-quickstart`](../model-promotion-quickstart/README.md).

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

**Download the verified research snapshot** from the [AIGov Integrations Hub release](https://github.com/AIGovDev/aigov-integrations/releases/tag/core-repro-b5c898ec).
The archive contains the unchanged Core binary and SDK wheel plus the quickstart.
It is a historical reproducibility asset, not a production Core release or the latest staging/main build.
The matching source and pinned registry dependencies are provided on the release page.

```bash
(
set -euo pipefail
curl -fL -o aigov-core-repro-b5c898ec-linux-x86_64.tar.gz \
  https://github.com/AIGovDev/aigov-integrations/releases/download/core-repro-b5c898ec/aigov-core-repro-b5c898ec-linux-x86_64.tar.gz
printf '%s  %s\n' \
  '7739cb1479321c46a2e917a70e7c5353dde493d4fcdf0b4b587405719fbead2f' \
  'aigov-core-repro-b5c898ec-linux-x86_64.tar.gz' | sha256sum -c -
mkdir core-build
tar -xzf aigov-core-repro-b5c898ec-linux-x86_64.tar.gz -C core-build
(cd core-build && sha256sum -c SHA256SUMS)
bash core-build/quickstart/quickstart.sh core-build "$(pg_config --bindir)"
)
```

No repository checkout is required for this path. If you already have this
repository, you can instead run `bash examples/authorization-quickstart/quickstart.sh ./core-build "$(pg_config --bindir)"`.
On a relocated PostgreSQL installation, pass its share directory as a third argument.

The script verifies the hashes of both artifacts, creates a fresh isolated
virtual environment, installs the wheel and constrained dependencies, initializes
a fresh password-protected PostgreSQL cluster, runs Core and the four scenarios,
verifies evidence, and shuts the processes down. It never accepts a database URL
or uses an existing database; both servers bind only to dynamically selected
localhost ports. All test data, credentials and processes are disposable.

The original build comes from [Core b5c898ec](https://github.com/AIGovDev/aigov-core/tree/b5c898ec5218e21e39a0e42031c149a6f3a33e9d) and the [verified CI run](https://github.com/AIGovDev/aigov-core/actions/runs/51625865546).
The CI artifact itself expires January 23, 2027, but the release asset above is
not subject to that CI retention window. The [build recipe](https://github.com/AIGovDev/aigov-core/blob/b5c898ec5218e21e39a0e42031c149a6f3a33e9d/.github/workflows/independent-reproducible-build.yml)
documents how to reproduce it. This quickstart requires matching artifact hashes;
it does not accept a differently built binary or wheel.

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
