#!/usr/bin/env bash
# Lint and render the aigov-core chart, and check that unsupported configurations are refused at render time.
# Used locally and by .github/workflows/helm-kind.yml. Needs helm only; no cluster.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CHART="${1:-deployments/helm/aigov-core}"
REV="${2:-6ca1b5b0e3a7c4d2f1e0a9b8c7d6e5f4a3b2c1d0}"
VALUES=(-f "$HERE/render-only-values.yaml")
fail=0

helm lint "$CHART" "${VALUES[@]}" >/dev/null
echo "ok   lint"

# Positive: a valid render with a revision, and the revision lands on the pod.
out="$(helm template t "$CHART" "${VALUES[@]}" --set image.revision="$REV")"
grep -q "aigov.dev/source-revision: \"$REV\"" <<<"$out" && echo "ok   revision annotation rendered" || { echo "FAIL revision annotation missing"; fail=1; }
grep -q "AIGOV_PRINCIPALS_JSON:" <<<"$out" && echo "ok   principals rendered into the secret" || { echo "FAIL principals missing from the secret"; fail=1; }

# Negative: each of these must be refused with a non-zero exit and a specific message.
refuse() {
  local label="$1" pattern="$2"; shift 2
  set +e; err="$(helm template t "$CHART" "$@" 2>&1 >/dev/null)"; rc=$?; set -e
  if [[ $rc -ne 0 ]] && grep -q -- "$pattern" <<<"$err"; then echo "ok   refused: $label"
  else echo "FAIL not refused as expected: $label (rc=$rc)"; fail=1; fi
}
refuse "replicaCount=0" "replicaCount must be at least 1" "${VALUES[@]}" --set replicaCount=0
refuse "replicaCount=2 on the filesystem ledger" "requires env.AIGOV_LEDGER_BACKEND=postgres" "${VALUES[@]}" --set replicaCount=2
refuse "replicaCount=2 with a ReadWriteOnce volume" "requires env.AIGOV_LEDGER_BACKEND=postgres" "${VALUES[@]}" --set replicaCount=2 --set env.AIGOV_LEDGER_BACKEND=postgres
refuse "unknown environment" "must be one of dev, staging, prod" "${VALUES[@]}" --set env.AIGOV_ENVIRONMENT=production
refuse "revision not a full SHA" "40-character commit SHA" "${VALUES[@]}" --set image.revision=ABC
refuse "no principals (the Core cannot issue without them)" "AIGOV_PRINCIPALS_JSON is required" --set-string secrets.AIGOV_API_KEYS_JSON='{"render-only-key":"render-tenant"}' --set-string secrets.AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX=0000000000000000000000000000000000000000000000000000000000000001
refuse "no API key tenant mapping" "AIGOV_API_KEYS_JSON is required" --set-string secrets.AIGOV_PRINCIPALS_JSON='{}' --set-string secrets.AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX=0000000000000000000000000000000000000000000000000000000000000001

# Positive: the multi-replica shape that the Core supports.
if helm template t "$CHART" "${VALUES[@]}" --set image.revision="$REV" --set replicaCount=2 --set env.AIGOV_LEDGER_BACKEND=postgres --set persistence.enabled=false >/dev/null; then
  echo "ok   accepted: replicaCount=2 on postgres without a volume"
else echo "FAIL replicaCount=2 on postgres without a volume was refused"; fail=1; fi

exit $fail
