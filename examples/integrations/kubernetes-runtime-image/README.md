# Report an observed Kubernetes image digest

This is a report-only fixture, not an admission control or a deployment
integration. It writes two single-platform OCI fixtures to a loopback-only
registry, verifies their fetched manifest bytes, and records synthetic
approval for A's manifest using a separate Core identity. The signed
authorization's input binding and Core ledger are verified. No Core tool runs
and neither image is attested as a real software build.

Two fresh disposable Pods run through ordinary Kubernetes; a third is
intentionally held unscheduled. The observer checks named, running, ready
container status with the fresh Pod UID. It reports MATCH for A, MISMATCH for
B, and UNKNOWN when it cannot identify the runtime. Only a canonical observed
manifest reference or a unique CRI config-to-registry-manifest relation can
supply an observed digest. Pod specification is never used as observed state.

The [branch-only workflow](../../../.github/workflows/kind-runtime-image-observation.yml)
shows exact pinned setup. After setting up the named kind cluster, loopback
registry, scratch Postgres DB, static probe and Core binary as in that
workflow, reproduce by running:

```sh
python examples/integrations/kubernetes-runtime-image/run_demo.py \
  --probe /tmp/probe --binary rust/target/release/aigov_audit \
  --database-url 'postgresql://aigov_demo:local_ci_only@127.0.0.1:5432/aigov_kube_observation'
```

The CI comparison step prints the JSON report. Use only a fresh local fixture;
do not target a real cluster. Works on the fixture's single-platform OCI
images, not arbitrary multi-arch, container runtimes, or production trust
roots. No remote publish or deployment.
