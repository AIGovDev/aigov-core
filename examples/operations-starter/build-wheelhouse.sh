#!/bin/sh
# Use on a connected build machine with the same Python/OS/CPU as the offline target.
set -eu
if [ "$#" != 1 ]; then
  echo "usage: $0 NEW-OUTPUT-DIRECTORY" >&2
  exit 2
fi
ops="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
repo="$(CDPATH='' cd -- "$ops/../.." && pwd)"
out="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve())' "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/wheels"
(
  cd "$repo/python"
  uv export --frozen --no-dev --no-emit-project --format requirements-txt > "$work/requirements.txt"
  python3 -m pip download --only-binary=:all: --require-hashes -r "$work/requirements.txt" -d "$work/wheels"
  uv build --wheel --out-dir "$work/wheels"
  git rev-parse HEAD > "$work/CORE_COMMIT"
)
cp "$ops/ops.py" "$work/"
python3 -c 'import platform,sys; print(platform.platform()); print(sys.version); print(platform.machine())' > "$work/BUILD_PLATFORM"
python3 "$ops/ops.py" collect "$work" "$out"
