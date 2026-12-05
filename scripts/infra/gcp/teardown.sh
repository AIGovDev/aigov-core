#!/usr/bin/env bash
# Delete ONLY the resources created by provision.sh (prefix aigov-val). DRY RUN by default.
set -euo pipefail
PROJECT="${PROJECT:-aigov-487418}"; ZONE="${ZONE:-us-central1-a}"; PREFIX="aigov-val"
run() { if [ "${CONFIRM_TEARDOWN:-}" = "yes-delete-validation-resources" ]; then "$@"; else echo "[dry-run] $*"; fi; }
run gcloud sql instances delete "${PREFIX}-pg" --project "$PROJECT" --quiet || true
run gcloud compute instances delete "${PREFIX}-core-a" "${PREFIX}-core-b" "${PREFIX}-etcd-c" --zone "$ZONE" --project "$PROJECT" --quiet || true
run gcloud compute firewall-rules delete "${PREFIX}-iap-ssh" "${PREFIX}-internal" --project "$PROJECT" --quiet || true
run gcloud compute addresses delete "${PREFIX}-psa" --global --project "$PROJECT" --quiet || true
run gcloud compute networks subnets delete "${PREFIX}-subnet" --region "${REGION:-us-central1}" --project "$PROJECT" --quiet || true
run gcloud compute networks delete "${PREFIX}-net" --project "$PROJECT" --quiet || true
echo "teardown done (dry-run unless CONFIRM_TEARDOWN was set). Verify in the console that no aigov-val resource remains."
