#!/usr/bin/env bash
# Synthetic local-key verification. No registry, public log, or production trust.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
cosign=$(command -v "${COSIGN_BIN:-cosign}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
export COSIGN_PASSWORD='' XDG_CACHE_HOME="$work/cache"
"$cosign" generate-key-pair --output-key-prefix demo
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}' > offline-config.json
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}' > offline-root.json
python3 "$here/sigstore_candidate.py" --case match > statement.json
type='https://example.invalid/aigov/approval-observation/v1'
subject=$(python3 -c 'import json; print(json.load(open("statement.json"))["subject"][0]["digest"]["sha256"])')
"$cosign" attest-blob --key demo.key --signing-config offline-config.json --statement statement.json --type "$type" --bundle synthetic.bundle.json --oidc-disable-ambient-providers --timeout 15s
verify() {
  "$cosign" verify-blob-attestation --key demo.pub --trusted-root offline-root.json --insecure-ignore-tlog --bundle synthetic.bundle.json --type "$type" --digest "$1" --digestAlg sha256 --timeout 15s
}
verify "$subject"
if verify "$(printf '2%.0s' {1..64})" > wrong.log 2>&1; then
  echo 'Wrong digest unexpectedly verified' >&2
  exit 1
fi
grep -Fq 'provided artifact digest does not match any digest in statement' wrong.log
printf '%s\n' 'Correct digest verified; changed digest rejected.'
