# Hosted Flux notification check (synthetic)

The integration workflow uses Flux 2.10.0 in a GitHub runner's disposable Kind
cluster. Source-controller reads the exact public PR commit; kustomize-controller
applies a single synthetic ConfigMap to a lab namespace using a separate
ConfigMap-limited service account. Notification-controller POSTs the real event
to an internal ClusterIP; the example maps it against source and applied
revisions read independently from the Kubernetes control plane.

The job checks a correlated report with the lab mapping and `UNKNOWN` when
the same delivered event has no release mapping. This does not attest a
production workload, signer, deployment approval, or application state.
There is no public callback endpoint or external integration account. The
internal HTTP sink is for this disposable test only; do not deploy it publicly.

## Replay the match rule locally

From `examples/integrations/expansion`, run `python flux/replay.py`. It posts
synthetic events to this recorder on 127.0.0.1 and maps what the recorder keeps.
It starts no cluster and is separate from the hosted job above.

A release ID needs a registered source and revision and four event fields:
`severity: info`, `reason: ReconciliationSucceeded`, `action: Reconcile` and
`reportingController: kustomize-controller`. A match is not proof of a
deployment. A `Reconcile` event sent while a Kustomization is being deleted can
still match.
