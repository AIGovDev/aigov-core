#!/usr/bin/env bash
set -euo pipefail

chart="deployments/helm/aigov-core"
command -v helm >/dev/null || { echo "helm is required" >&2; exit 127; }
helm lint "$chart"
rendered="$(mktemp)"
error_log="$(mktemp)"
trap 'rm -f "$rendered" "$error_log"' EXIT
helm template aigov-core "$chart" > "$rendered"
python3 - "$rendered" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
checks = {
    "exactly one replica": "replicas: 1" in text,
    "non-overlapping rollout": "type: Recreate" in text,
    "non-root runtime": "runAsNonRoot: true" in text,
    "restricted container privileges": "allowPrivilegeEscalation: false" in text,
    "read-only root filesystem": "readOnlyRootFilesystem: true" in text,
}
failed = [name for name, ok in checks.items() if not ok]
if failed:
    raise SystemExit("Helm render missing: " + ", ".join(failed))
PY

if helm template aigov-core "$chart" --set replicaCount=2 > /dev/null 2>"$error_log"; then
  echo "Helm chart accepted unsupported replicaCount=2" >&2
  exit 1
fi
grep -q 'requires exactly one replica' "$error_log"
echo "helm-chart-check passed (default render safe; replicaCount=2 refused)."
