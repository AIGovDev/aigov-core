#!/usr/bin/env bash
# Start the explicitly local, synthetic developer stack. No hosted account required.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
COMPOSE=(docker compose --project-name aigov-quickstart --file "$ROOT/docker-compose.yml")
BASE="http://127.0.0.1:8088"
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

for command in docker curl python3; do
  command -v "$command" >/dev/null 2>&1 || { echo "Missing prerequisite: $command" >&2; exit 1; }
done
docker compose version >/dev/null
docker info >/dev/null
"${COMPOSE[@]}" config --quiet
echo "Building and starting the isolated local Compose project (first build can take several minutes)..."
"${COMPOSE[@]}" up --build --detach

# Never probe a hosted URL, and never perform a real external action.
ready=false
for ((attempt=1; attempt<=90; attempt++)); do
  if curl --noproxy '*' --max-time 2 -fsS "$BASE/health" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 2
done
if [[ "$ready" != true ]]; then
  echo "Core did not respond at $BASE. Inspect: docker compose --project-name aigov-quickstart logs --tail=100" >&2
  exit 1
fi

run_id="$(python3 -c 'from uuid import uuid4; print("quickstart-" + str(uuid4()))')"
AIGOV_AUDIT_BASE_URL="$BASE" AIGOV_API_KEY=test-key \
  AIGOV_RUN_ID="$run_id" AIGOV_EVENT_ID="$run_id-discovery" \
  bash "$ROOT/examples/basic-runtime-client/smoke-runtime.sh"
echo "Local synthetic quickstart passed (BLOCKED is expected)."
echo "To stop the stack without deleting the local data volume:"
echo "  docker compose --project-name aigov-quickstart down"
