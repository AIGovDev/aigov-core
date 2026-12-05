#!/usr/bin/env bash
set -euo pipefail

chart="deployments/helm/aigov-core"
# Test values for the required secrets (API keys and tenant mapping). The chart refuses to render without them.
values="scripts/helm/render-only-values.yaml"
command -v helm >/dev/null || { echo "helm is required" >&2; exit 127; }
helm lint "$chart" -f "$values"
rendered="$(mktemp)"
error_log="$(mktemp)"
trap 'rm -f "$rendered" "$error_log"' EXIT
helm template aigov-core "$chart" -f "$values" > "$rendered"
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

if helm template aigov-core "$chart" -f "$values" --set replicaCount=2 > /dev/null 2>"$error_log"; then
  echo "Helm chart accepted replicaCount=2 under the default ledger configuration" >&2
  exit 1
fi
# The default configuration (filesystem ledger, persistent volume) refuses more than one replica. The PostgreSQL opt-in is validated by scripts/helm/validate_chart.sh.
grep -q 'requires env.AIGOV_LEDGER_BACKEND=postgres' "$error_log"
echo "helm-chart-check passed (default render safe; replicaCount=2 refused)."
