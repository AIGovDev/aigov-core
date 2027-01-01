# Independent replication: evidence verification

**Research question:** Can an independent operator reproduce a ledger-derived verdict and verify the corresponding audit export using the public runtime alone?

## Reference protocol

Reference code: [pinned revision](https://github.com/AIGovDev/aigov-core/tree/716b4be211631842e0e269fe78f4458953f6f0b4). Use Docker with Compose v2, curl and Python 3; image compilation may take several minutes or longer depending on machine. Use a disposable local environment only.

```bash
git clone https://github.com/AIGovDev/aigov-core.git
cd aigov-core
git checkout --detach 716b4be211631842e0e269fe78f4458953f6f0b4
# Stamp the checked-out revision into the image so /health does not report
# build_revision="unknown". The compose file forwards this build arg; without
# the export it defaults to "unknown". This is self-reported build metadata,
# not a provenance attestation — the detached checkout remains the trust anchor.
export AIGOV_BUILD_REVISION="$(git rev-parse HEAD)"
docker compose up --build -d
for i in $(seq 1 60); do
  curl -fsS http://127.0.0.1:8088/health >/dev/null && break
  sleep 2
done
curl -fsS http://127.0.0.1:8088/health
# Expected: "build_revision":"716b4be211631842e0e269fe78f4458953f6f0b4".
# If it stays "unknown", the build arg was not forwarded (for example an older
# compose file); record that honestly rather than treating /health as revision proof.
AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088 \
AIGOV_API_KEY=test-key \
AIGOV_RUN_ID="replication-$(date +%s)" \
bash examples/basic-runtime-client/smoke-runtime.sh
docker compose down
```

The expected result is a successful smoke check covering evidence ingestion, the ledger-derived **BLOCKED** verdict, export, and verification. BLOCKED is expected for an incomplete synthetic evidence sequence. Record actual output, exit code, revision and architecture; report provisioning or verification errors separately. The development credential is local only.

## Extend independently

- Reproduce on a second OS/architecture and report setup failures as well as successes.
- Using the [signed export verification guide](../signed-audit-export-verifier.md), compare an intact synthetic export with a copy changed after export. Specify the trusted key and chain head assumptions and record which exact check rejects the alteration.
- For an agent experiment, compare a wrapped registered tool with an unwrapped path using the [smolagents trust assumptions](../integrations/smolagents-trusted-execution.md). Use a harmless synthetic side effect. Record authorization, performer invocation and independently observed effect separately; do not treat a verdict as proof of execution.

These are proposed independent studies, not completed third-party results. Hash integrity alone does not establish provenance or real-world execution, unwrapped actions may bypass control, and the general governance overlay is not a production enforcement guarantee. No legal compliance inference follows.

## Report and cite

Open an [issue](https://github.com/AIGovDev/aigov-core/issues/new) with revision, environment, commands, observed vs expected outcomes, raw safe artifacts and limitations. Negative or inconclusive results are useful. Follow [CONTRIBUTING](../../CONTRIBUTING.md) and [SECURITY](../../SECURITY.md) for private vulnerability reporting. For citation, use [CITATION.cff](../../CITATION.cff) and identify the tested commit; see [citation guidance](citation-guide.md).
