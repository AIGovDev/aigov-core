#!/usr/bin/env bash
# Shared environment for the AI Tinkerers talk demo scripts.
# Source this, don't execute it: `source examples/talk-demo/env.sh`
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

export AIGOV_LEDGER_DIR="$REPO_ROOT/.aigov-ledger"
export AIGOV_API_KEY="talk-demo-key"
export AIGOV_API_KEYS="$AIGOV_API_KEY"
export AIGOV_API_KEYS_JSON="{\"$AIGOV_API_KEY\":\"local-dev\"}"
export AIGOV_ENVIRONMENT=dev
export AIGOV_POLICY_DIR="$REPO_ROOT/rust"
export AIGOV_AUDIT_BASE_URL="http://127.0.0.1:8088"
export AIGOV_PROJECT="ai-tinkerers-demo"

# Demo-only Ed25519 keypair for signing exported audit bundles (Beat C-extra).
# Not a secret: this is a throwaway local-dev signer, not used anywhere real.
export AIGOV_DEMO_ISSUER_ID="ai-tinkerers-demo"
export AIGOV_DEMO_SIGNING_SEED_HEX="d8cc4107d166accf57ebc54cd791934d1ebcbf1c216b548d1e5500a220975906"
export AIGOV_DEMO_SIGNING_PUBKEY_B64="YPzPMWSjUmZNGmKMbW6FRK1vEefYZfXFrZFdmq/5ZiY="

mkdir -p "$AIGOV_LEDGER_DIR"
