#!/bin/sh
# Validate one independently signed historical export with two release-specific CLI binaries.
set -eu
if [ "$#" != 4 ]; then
  echo "usage: $0 OLD-AIGOV NEW-AIGOV HISTORICAL-EXPORT TRUST-JSON" >&2
  exit 2
fi
old="$1"; new="$2"; export_file="$3"; trust_file="$4"
export AIGOV_POLICY_TRUST_ED25519_JSON="$(cat "$trust_file")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
"$old" verify-audit-export --path "$export_file" > "$tmp/old.json"
"$new" verify-audit-export --path "$export_file" > "$tmp/new.json"
python3 - "$tmp/old.json" "$tmp/new.json" <<'PY'
import json
import sys
from pathlib import Path

a, b = [json.loads(Path(path).read_text(encoding="utf-8")) for path in sys.argv[1:]]
keys = ("run_id", "schema_version", "decision_verdict", "events_content_sha256", "bundle_sha256")
if a.get("ok") is not True or b.get("ok") is not True:
    raise SystemExit("Both verifiers must pass")
if not all(k in a and k in b and a[k] == b[k] for k in keys):
    raise SystemExit("Export facts changed")
print("Both verifiers confirmed the same export facts. Live migrations were not exercised.")
PY
