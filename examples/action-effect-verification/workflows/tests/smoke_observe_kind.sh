#!/usr/bin/env bash
# Run only after the workflow creates the single-use aigov-effect-smoke cluster.
set -euo pipefail

src="$PWD/examples/action-effect-verification/workflows/tools/observe-release.py"
out="${RUNNER_TEMP:?Use an isolated GH-hosted runner}/aigov-kind-observation"
mkdir -p "$out"
test -f "$src"
# Ensure the test never falls back to some other kubeconfig context.
from="kind-aigov-effect-smoke"
ctx="aigov-demo-staging"
ns="aigov-demo-staging"
repo="registry.k8s.io/pause"
kind get clusters | grep -Fxq 'aigov-effect-smoke'
kubectl config rename-context "$from" "$ctx"
k=(kubectl --context "$ctx" --namespace "$ns")
"${k[@]}" create namespace "$ns"

# The approved digest must represent the amd64 *manifest*, not the index or config.
resolve() {
  local tag="$1"
  docker buildx imagetools inspect --raw "$repo:$tag" |
    jq -er '
      [.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64") | .digest]
      | if length==1 and (.[0]|test("^sha256:[0-9a-f]{64}$")) then .[0] else error("Expected one amd64 manifest") end
    '
}
a="$(resolve 3.9)"
b="$(resolve 3.10)"
test "$a" != "$b"
# Resolve and report immutable platform digests before touching the deployment.
jq -n --arg repo "$repo" --arg a "$a" --arg b "$b" '{repository:$repo,platform:"linux/amd64",A:$a,B:$b}' > "$out/fixtures.json"
"${k[@]}" apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: digest-fixture
spec:
  revisionHistoryLimit: 2
  replicas: 1
  selector:
    matchLabels:
      app: digest-fixture
  template:
    metadata:
      labels:
        app: digest-fixture
    spec:
      nodeSelector:
        kubernetes.io/arch: amd64
      containers:
        - name: pause
          image: ${repo}@${a}
          imagePullPolicy: IfNotPresent
YAML

await_observed_fixture() {
  local expected="$1"
  "${k[@]}" rollout status deployment/digest-fixture --timeout=120s
  # Scope the check to ready, non-terminating pods. Treat raw config IDs or absent
  # repository digests as incompatible runtime, never as success.
  "${k[@]}" get pods -l app=digest-fixture -o json |
    jq -e --arg d "$expected" '
      [.items[] | select(.metadata.deletionTimestamp==null)
       | .status.containerStatuses[]?
       | select(.name=="pause" and .ready==true)
       | .imageID] as $ids
      | if ($ids|length)!=1 or ($ids[0]|type)!="string"
        or ($ids[0]|endswith("@"+$d)|not)
        then error("Runtime imageID is missing or not the expected repository-qualified platform digest")
        else true end
    ' >/dev/null
}

observe() {
  local artifact="$1" digest="$2" verdict="$3" deployment="${4:-digest-fixture}"
  local expected_rc=1 rc=0 n
  [[ "$verdict" != MATCH ]] || expected_rc=0
  for n in {1..5}; do
    rc=0
    (
      cd "$out"
      DEPLOYMENT="$deployment" CONTAINER=pause EXPECTED_DIGEST="$digest"         python3 "$src"
    ) || rc=$?
    mv "$out/aigov-release-verification.json" "$out/$artifact.json"
    if [[ "$rc" == "$expected_rc" ]] &&
      jq -e --arg want "$verdict" --arg digest "$digest"          '.verdict==$want and .expected_digest==$digest and .source=="kubernetes_pod_status_imageID"' "$out/$artifact.json" >/dev/null; then
      return 0
    fi
    # ResourceVersion can change immediately after a real rollout. A definitive
    # mismatch isn't retried as if the cluster were still converging.
    jq -e '.verdict=="UNKNOWN"' "$out/$artifact.json" >/dev/null || break
    sleep 2
  done
  printf 'Unexpected report for %s (rc=%s):\n' "$artifact" "$rc" >&2
  cat "$out/$artifact.json" >&2
  return 1
}

await_observed_fixture "$a"
observe 01-running-A-approved-A "$a" MATCH
observe 02-running-A-approved-B "$b" MISMATCH
"${k[@]}" set image deployment/digest-fixture "pause=$repo@$b"
await_observed_fixture "$b"
observe 03-running-B-approved-B "$b" MATCH
"${k[@]}" rollout undo deployment/digest-fixture
await_observed_fixture "$a"
observe 04-rolled-back-A-approved-B "$b" MISMATCH
observe 05-rolled-back-A-approved-A "$a" MATCH
observe 06-missing-deployment "$a" UNKNOWN absent-digest-fixture
