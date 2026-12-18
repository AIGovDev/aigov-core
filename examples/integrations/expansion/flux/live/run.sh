#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]
context=kind-aigov-flux-live
kub() { kubectl --context "$context" "$@"; }
ns=flux-system
lab=examples/integrations/expansion/flux/live
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 -I - "$GITHUB_EVENT_PATH" "$work" <<'PY'
import json
import re
import sys
from pathlib import Path

event = json.loads(Path(sys.argv[1]).read_text())
head = event["pull_request"]["head"]
repo = head["repo"]["full_name"]
sha = head["sha"]
if repo != "AIGovDev/aigov-core" or not re.fullmatch(r"[a-f0-9]{40}", sha):
    raise SystemExit("Require the reviewed public AIGov Core PR head")
source = {
    "apiVersion": "source.toolkit.fluxcd.io/v1",
    "kind": "GitRepository",
    "metadata": {"name": "aigov-flux-live", "namespace": "flux-system"},
    "spec": {
        "interval": "1m",
        "url": f"https://github.com/{repo}.git",
        "ref": {"branch": head["ref"], "commit": sha},
    },
}
work = Path(sys.argv[2])
(work / "source.json").write_text(json.dumps(source))
(work / "expected.sha").write_text(sha)
PY

curl -fsSL --retry 4 --connect-timeout 20 --max-time 120 \
  https://github.com/fluxcd/flux2/releases/download/v2.10.0/install.yaml \
  -o "$work/flux-install.yaml"
echo "a8c838ccd9be5d30eba9df87cd229b7c4eb80c0049fba1bc3b9840829f267f28  $work/flux-install.yaml" | sha256sum --check
kub apply --server-side -f "$work/flux-install.yaml"
for resource in   alerts.notification.toolkit.fluxcd.io providers.notification.toolkit.fluxcd.io   gitrepositories.source.toolkit.fluxcd.io kustomizations.kustomize.toolkit.fluxcd.io; do
  kub wait --for=condition=Established --timeout=90s "crd/$resource"
done
for controller in source-controller kustomize-controller notification-controller; do
  kub -n "$ns" rollout status "deployment/$controller" --timeout=180s
done
kub -n "$ns" create configmap aigov-flux-sink-code --from-file=receiver.py="$lab/receiver.py"
kub apply -f "$lab/receiver.yml"
kub -n "$ns" rollout status deployment/aigov-flux-event-sink --timeout=120s
# Flux Notification Provider/Alert v1 are static resources without status conditions.
kub -n "$ns" get provider/aigov-flux-event-sink alert/aigov-flux-live
kub apply -f "$work/source.json"
kub -n "$ns" wait gitrepository/aigov-flux-live --for=condition=Ready --timeout=180s
kub apply -f "$lab/reconcile.yml"
kub -n "$ns" wait kustomization.kustomize.toolkit.fluxcd.io/aigov-flux-live --for=condition=Ready --timeout=180s
kub -n "$ns" get gitrepository/aigov-flux-live -o json > "$work/git.json"
kub -n "$ns" get kustomization.kustomize.toolkit.fluxcd.io/aigov-flux-live -o json > "$work/applied.json"
kub -n aigov-flux-fixture get configmap/aigov-flux-synthetic-workload -o json > "$work/workload.json"

for attempt in {1..20}; do
  kub -n "$ns" logs deployment/aigov-flux-event-sink > "$work/events.jsonl"
  if python3 "$lab/verify.py" "$work"; then
    exit 0
  fi
  sleep 3
done
kub -n "$ns" logs deployment/aigov-flux-event-sink --tail=20 || true
echo "No matching Flux notification reached the internal observer" >&2
exit 1
