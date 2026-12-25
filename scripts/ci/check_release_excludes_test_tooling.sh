#!/usr/bin/env bash
# Verifies that test-signing tooling cannot reach a release build:
#  1. `test-fixtures` is not a default feature.
#  2. The test signer declares required-features = ["test-fixtures"].
#  3. Building the signer without the feature is refused.
# Run from the repository root. Exits non-zero on any violation.
set -euo pipefail
cd "$(dirname "$0")/../../rust"

fail() { echo "RELEASE CHECK FAILED: $*" >&2; exit 1; }

default_features=$(python3 - <<'PY'
import tomllib
doc = tomllib.load(open("Cargo.toml", "rb"))
print(" ".join(doc.get("features", {}).get("default", [])))
PY
)
case " $default_features " in *" test-fixtures "*) fail "test-fixtures is a default feature";; esac

python3 - <<'PY' || fail "aigov_test_signer must declare required-features = [\"test-fixtures\"]"
import tomllib, sys
doc = tomllib.load(open("Cargo.toml", "rb"))
bins = {b["name"]: b for b in doc.get("bin", [])}
sys.exit(0 if bins.get("aigov_test_signer", {}).get("required-features") == ["test-fixtures"] else 1)
PY

if cargo build --quiet --bin aigov_test_signer >/dev/null 2>&1; then
  fail "aigov_test_signer built without the test-fixtures feature"
fi
echo "release check passed: test-signing tooling is excluded from default builds"
