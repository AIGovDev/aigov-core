# Kubernetes runtime image observation fixture

## Evaluation gate

- Adds a branch-only disposable CI integration. Build and signing are separate from read-only authorization and runtime observation. The source branch put no image in an external registry.
- The previous exact-head [real Core, OCI registry and kind run](https://github.com/AIGovDev/aigov-core/actions/runs/50041513906/job/154264590618) verified separate fresh A/B Pods as MATCH/MISMATCH and held Pod as UNKNOWN. That run did not attest build provenance.
- The follow-up binds raw OCI manifest bytes to independent GitHub build statements (not a remote image envelope), serves the same manifest from an isolated registry, checks a signed Core approval bound to exact digest, and observes ready named containers, not the Pod spec. Confidence must come from the hosted follow-up run. Local verification of accepted exact subject versus wrong digest, changed bytes and verifier failure used a CLI test double; six runtime resolver cases were tested locally.
- Authorization, provenance, immutable registry bytes, and observed container are separate stages in the JSON report. There is no external deployment and no support claim for normalizing multi-platform indices.

## Human approval gate

No real workload, production credential, policy change, remote registry publication, admission control, or external deployment is authorized. A/B run only inside ephemeral kind with a synthetic approval. No Core executable tool is invoked. Normal CI and review apply.
