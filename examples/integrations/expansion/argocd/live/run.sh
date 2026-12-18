#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]
context=kind-aigov-argocd-live
kub() { kubectl --context "$context" "$@"; }
ns=argocd
base=examples/integrations/expansion
lab="$base/argocd/live"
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

source = f"https://github.com/{repo}.git"
dest = {"server": "https://kubernetes.default.svc", "namespace": "argocd"}
project = {
    "apiVersion": "argoproj.io/v1alpha1",
    "kind": "AppProject",
    "metadata": {"name": "aigov-fixture", "namespace": "argocd"},
    "spec": {
        "sourceRepos": [source],
        "destinations": [dest],
        "namespaceResourceWhitelist": [
            {"group": "", "kind": "ConfigMap"},
            {"group": "", "kind": "ServiceAccount"},
            {"group": "rbac.authorization.k8s.io", "kind": "Role"},
            {"group": "rbac.authorization.k8s.io", "kind": "RoleBinding"},
            {"group": "batch", "kind": "Job"},
        ],
    },
}
application = {
    "apiVersion": "argoproj.io/v1alpha1",
    "kind": "Application",
    "metadata": {"name": "aigov-fixture", "namespace": "argocd"},
    "spec": {
        "project": "aigov-fixture",
        "source": {
            "repoURL": source, "targetRevision": sha,
            "path": "examples/integrations/expansion/argocd",
        },
        "destination": dest,
        "syncPolicy": {"automated": {"prune": False, "selfHeal": False}},
    },
}
work = Path(sys.argv[2])
(work / "project.json").write_text(json.dumps(project))
(work / "application.json").write_text(json.dumps(application))
(work / "expected.sha").write_text(sha)
PY

curl -fsSL --retry 4 --connect-timeout 20 --max-time 120 \
  https://raw.githubusercontent.com/argoproj/argo-cd/803c55c4f03d8800ec228b9c24dd302c23df2ec1/manifests/install.yaml \
  -o "$work/argocd-install.yaml"
echo "d66136c93d0bb5af563e5dc784dfdf1276e13a2e2dbcd559454c84ebebcfbb04  $work/argocd-install.yaml" | sha256sum --check
kub create namespace "$ns"
kub -n "$ns" apply --server-side -f "$work/argocd-install.yaml"
for resource in applications.argoproj.io appprojects.argoproj.io; do
  kub wait --for=condition=Established --timeout=90s "crd/$resource"
done
kub -n "$ns" rollout status deployment/argocd-redis --timeout=180s
kub -n "$ns" rollout status deployment/argocd-repo-server --timeout=180s
kub -n "$ns" rollout status statefulset/argocd-application-controller --timeout=180s
kub -n "$ns" create configmap aigov-revision-observer-code --from-file=observer.py="$base/observer.py"
kub apply -f "$work/project.json"
kub apply -f "$work/application.json"
# The Kind action's kubectl client does not support JSONPath in kubectl wait.
phase=""
for attempt in {1..60}; do
  phase=$(kub -n "$ns" get application.argoproj.io/aigov-fixture -o jsonpath='{.status.operationState.phase}')
  case "$phase" in
    Succeeded) break ;;
    Failed|Error) echo "Argo CD sync ended in $phase" >&2; exit 1 ;;
  esac
  sleep 4
done
[[ "$phase" == Succeeded ]]
kub -n "$ns" wait --for=condition=Complete --timeout=30s job/aigov-revision-observer
kub -n "$ns" get application.argoproj.io/aigov-fixture -o json > "$work/app.json"
kub -n "$ns" get configmap/aigov-argocd-synthetic-workload -o json > "$work/workload.json"
kub -n "$ns" get job/aigov-revision-observer -o json > "$work/job.json"
kub -n "$ns" logs job/aigov-revision-observer > "$work/observation.json"

identity="system:serviceaccount:$ns:aigov-revision-observer"
[[ "$(kub -n "$ns" auth can-i get applications.argoproj.io/aigov-fixture --as "$identity")" == yes ]]
[[ "$(kub -n "$ns" auth can-i patch applications.argoproj.io/aigov-fixture --as "$identity" || true)" == no ]]
[[ "$(kub -n "$ns" auth can-i get applications.argoproj.io/other-fixture --as "$identity" || true)" == no ]]
python3 "$lab/verify.py" "$work"
