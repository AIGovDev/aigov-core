#!/usr/bin/env bash
# CI-only disposable local registry. Never target a real registry or use production keys.
set -euo pipefail
umask 077
work=$(mktemp -d)
reg="aigov-local-reg-${RANDOM}-${RANDOM}"
export COSIGN_PASSWORD='' DOCKER_CONFIG="$work/docker"
mkdir "$DOCKER_CONFIG"
unset COSIGN_REPOSITORY COSIGN_EXPERIMENTAL SIGSTORE_ID_TOKEN
trap 'docker rm -f "$reg" >/dev/null 2>&1 || true; rm -rf -- "$work"' EXIT
cd "$work"
docker run -d --name "$reg" -p 127.0.0.1::5000 registry:2.8.3 >/dev/null
addr=$(docker port "$reg" 5000/tcp)
[[ "$addr" =~ ^127\.0\.0\.1:[0-9]+$ ]]
curl --noproxy '*' -fsS --retry 20 --retry-all-errors --retry-delay 1 "http://$addr/v2/" >/dev/null
printf 'FROM scratch\nCOPY fixture /fixture\n' >Dockerfile
valid_subject() { [[ "$1" =~ ^127\.0\.0\.1:[0-9]+/aigov/fixture@sha256:[0-9a-f]{64}$ ]]; }
for name in a b; do
  printf 'isolated AIGov fixture %s\n' "$name" >fixture
  docker build --network=none --pull=false -q -t "$addr/aigov/fixture:$name" . >/dev/null
  docker push "$addr/aigov/fixture:$name" >/dev/null
  digest=$(curl --noproxy '*' -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' "http://$addr/v2/aigov/fixture/manifests/$name" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:" {print $2}')
  d="$addr/aigov/fixture@$digest"
  valid_subject "$d"
  printf '%s\n' "$d" >"$name.ref"
done
a=$(cat a.ref); b=$(cat b.ref); [[ "$a" != "$b" ]]
if valid_subject "$addr/aigov/fixture:a"; then echo 'mutable tag accepted'; exit 1; fi
kind='https://example.invalid/aigov/approval-observation/v1'
cosign generate-key-pair --output-key-prefix demo >/dev/null
cosign generate-key-pair --output-key-prefix other >/dev/null
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}' > offline-config.json
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}' > offline-root.json
jq -n --arg digest "${a#*@}" '{synthetic:true,approvedDigest:$digest,observedDigest:$digest,result:"MATCH"}' >p.json
cosign attest --yes --signing-config offline-config.json --oidc-disable-ambient-providers --allow-http-registry --key demo.key --type "$kind" --predicate p.json "$a"
verify() { cosign verify-attestation --insecure-ignore-tlog --trusted-root offline-root.json --allow-http-registry --key "$1" --type "$kind" "$2"; }
verify demo.pub "$a" > verified.json
jq -se --arg digest "${a##*:}" --arg type "$kind" '
  [ .[] | if type == "array" then .[] else . end
    | .payload | @base64d | fromjson
    | select(.predicateType == $type
        and ([.subject[].digest.sha256] == [$digest])
        and .predicate.synthetic == true
        and .predicate.result == "MATCH"
        and .predicate.approvedDigest == ("sha256:" + $digest)
        and .predicate.observedDigest == ("sha256:" + $digest)) ] | length == 1
' verified.json >/dev/null
if verify demo.pub "$b" >/dev/null 2>&1; then echo 'wrong subject accepted'; exit 1; fi
if verify other.pub "$a" >/dev/null 2>&1; then echo 'wrong key accepted'; exit 1; fi
echo 'Loopback OCI: correct subject passed; wrong subject, wrong key and mutable input rejected.'
