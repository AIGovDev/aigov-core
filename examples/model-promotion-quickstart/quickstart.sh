#!/usr/bin/env bash
# Canonical model-promotion quickstart. Builds Core and the SDK from this repository (no prebuilt artifact, no cloud, no paid service).
# Needs a local, disposable PostgreSQL server: the run creates one database and drops it.
#
#   AIGOV_QS_PG_ADMIN_URL=postgres://<user>@127.0.0.1:<port>/postgres ./quickstart.sh
#
# Optional: AIGOV_QS_WORK=<dir> keeps the venv and the SDK copy in that directory (default: a fresh temporary directory).
# Optional: AIGOV_QS_PYTHON=<python3.12> selects the interpreter (default: python3). Some Homebrew builds cannot run ensurepip.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
: "${AIGOV_QS_PG_ADMIN_URL:?set AIGOV_QS_PG_ADMIN_URL to a local disposable PostgreSQL server}"
command -v cargo >/dev/null || { echo "quickstart: cargo is required to build Core from this repository" >&2; exit 2; }
PY="${AIGOV_QS_PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "quickstart: $PY is required (set AIGOV_QS_PYTHON)" >&2; exit 2; }
WORK="${AIGOV_QS_WORK:-$(mktemp -d -t aigov-qs)}"
mkdir -p "$WORK"

# 1. Core, built from this checkout at the locked dependency set.
(cd "$REPO/rust" && cargo build --release --locked --bin aigov_audit)
export AIGOV_CORE_BIN="$REPO/rust/target/release/aigov_audit"

# 2. The SDK, from a copy of the source tree (so the build leaves no files in the repository) with the post-quantum extra.
rm -rf "$WORK/sdk-src" && cp -R "$REPO/python" "$WORK/sdk-src"
"$PY" -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install --quiet --no-cache-dir "$WORK/sdk-src[pqc]"

# 3. The quickstart: a fresh database, a fresh Core, one approval, one authorization, one execution, and the refusals.
"$WORK/venv/bin/python" "$HERE/run.py"
