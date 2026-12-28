#!/usr/bin/env bash
# Fresh venv, pinned CI build, disposable PostgreSQL and Core. No existing DB or account.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 CORE_ARTIFACT_DIR POSTGRES_BIN_DIR [POSTGRES_SHARE_DIR]" >&2
  exit 2
fi
artifact="$(cd "$1" && pwd)"
pg_bin="$(cd "$2" && pwd)"
wheel="$artifact/aigov_py-0.4.0rc1-py3-none-any.whl"
python3 - "$artifact" <<'PY'
import hashlib
import pathlib
import sys
pins = {
    "aigov_audit": "1e22e22af1af6a5fcbd91b9b0c2cec72db2beb8570801353444b49a4990606c9",
    "aigov_py-0.4.0rc1-py3-none-any.whl": "1fd76e29a0939eba7ef600a7da6c5d57838634b799087f737863550e4b25302f",
}
for name, expected in pins.items():
    with (pathlib.Path(sys.argv[1]) / name).open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise SystemExit(f"SHA256 mismatch: {name}")
print("Core binary and SDK wheel: SHA256 verified")
PY
env_dir="$(mktemp -d)"
trap 'rm -rf -- "$env_dir"' EXIT
python3 -m venv "$env_dir/venv"
"$env_dir/venv/bin/python" -m pip --isolated install --disable-pip-version-check --no-cache-dir --quiet -c "$HERE/requirements.constraints.txt" "$wheel"
extra=()
if [[ $# -eq 3 ]]; then extra=(--pg-share "$3"); fi
"$env_dir/venv/bin/python" "$HERE/run.py" --binary "$artifact/aigov_audit" --pg-bin "$pg_bin" "${extra[@]}"
