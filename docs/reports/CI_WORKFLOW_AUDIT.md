# AIGov Core CI workflow audit — 2027-01-01

## Scope and pinned evidence

- Main: [296fc395](https://github.com/AIGovDev/aigov-core/tree/296fc39571f77113e5ef5fee9c41a51b729d9056).
- Staging: [182b534](https://github.com/AIGovDev/aigov-core/tree/182b534cce5e3a543e66cbbfd709ff25e6fc23af).
- Architectural migration: [PR #742](https://github.com/AIGovDev/aigov-core/pull/742), audited head [20b15fa](https://github.com/AIGovDev/aigov-core/tree/20b15fabdbb595af780e16ef53adf2b023813348). All 43 workflow blobs match staging at these heads.
- Cleanup: [PR #755](https://github.com/AIGovDev/aigov-core/pull/755), branch `ci/core-workflow-audit-20270101` (targets staging), implementation [d45fe2f](https://github.com/AIGovDev/aigov-core/commit/d45fe2f2ea46865ec8e056a145d07b36404dc319). No merge or deployment authorized.
- No Core/SDK runtime code, external integration examples, architectural decisions, evidence reports, release gates, or rulesets are changed by this cleanup.

## Inventory summary

| Snapshot | Workflow files | Defined jobs (before matrix expansion) |
|---|---:|---:|
| main before | 27 | 62 |
| staging before | 43 | 81 |
| #742 before | 43 | 81 |
| cleanup candidate | 35 | 77 |

Nine old files removed (three retired, six consolidated); one manually dispatched file added. Configured job counts are not billable minutes; matrix expansion, caching, conditional jobs, queues and runner speed affect usage. No hosted cost or wall-time savings are asserted. The retired one-shot and branch-only jobs were already narrowly scoped; Hugging Face was weekly, most others path-filtered, Grafana included normal runtime/packaging paths. None is a required check. The new workflow is not part of PR, push, merge-group, schedule, release or workflow-call events.

## Complete classification and before/after inventory

| Workflow | main | staging | #742 | after | Decision | Purpose, relevance, duplication and separation | Dependencies/resource limits |
|---|---|---|---|---|---|---|---|
| `action-core-compatibility.yml` | — | yes | yes | yes | KEEP | Same-revision root and nested composite actions validate mandatory evidence export against disposable Core. Not interchangeable with portable unit checks; retain product interface compatibility. | Docker Compose, Python/CLI, isolated Core; 30 min cap. |
| `action-effect-smoke.yml` | — | yes | yes | yes | KEEP | Independent local action-effect observation (post-deploy/rollback) and OCI signing roundtrip, not an external deployment. Complements provenance and container checks. | Disposable kind/loopback registry and Cosign; 12 + 10 min caps. |
| `agent-reference.yml` | yes | yes | yes | yes | KEEP | Required integration-gate. Shared digest-verified release binary, in-process, service, synthetic customer, crash-consistency and installed SDK validation. Locally exercised Temporal/smolagents references are part of existing approved coverage, not optional live-provider demos. Fail-closed scope and evidence retained. | Rust/Python, PostgreSQL service, artifact transfer; 5/30/20/45/45/45/45/5 min job caps; full scheduled and push coverage. |
| `aigov-ci.yml` | yes | yes | yes | yes | KEEP | Required portable Rust/Python/runtime, docs, Helm, offline reference integration, CLA and portable evidence checks. Local Langfuse wire smoke remains: not the retired self-hosted one-shot. | Rust/Cargo cache, Python, Helm/kind, Docker; 15 min cap. |
| `aigov-smoke.yml` | yes | yes | yes | yes | OPTIONAL | Manual operator smoke for synthetic evidence (not production); unique ready-to-run CLI demonstration, already non-blocking. | Python CLI; no explicit timeout in file. |
| `aionara-offline.yml` | — | yes | yes | — | REMOVE | Dedicated PR job for a historical, synthetic AIONARA-shaped adapter. Not a required status, live service validation or release dependency. Preserve examples and archived report; broad authorization guarantees remain in Core gates. | Rust release build, Python, PostgreSQL 16; 45 min cap. |
| `cla-audit.yml` | yes | yes | yes | yes | KEEP | Trusted independent CLA audit, explicitly not required but provides complementary verification. Not redundant with enforcement status. | Trusted repository checkout; 5 min cap. |
| `cla-enforcement.yml` | yes | yes | yes | yes | KEEP | Posts mandatory CLA / agreement via trusted code; preserves comment/recheck and merge-group behavior. | GitHub API/first-party CLA; 10 min cap. |
| `compliance.yml` | yes | yes | yes | yes | KEEP | Required compliance-gate aggregates reports, verification, evidence packs, and upload. No changes to report or enforcement semantics. | Python/Rust, artifacts; make/evidence jobs 25/20 min plus other jobs, gate 5 min. |
| `concurrent-isolation-ci.yml` | yes | yes | yes | yes | KEEP | Unique real concurrent isolation/cleanup stress on disposable resources; protects integrity and durability, not an external adoption experiment. | PostgreSQL 16, etcd, Rust build, Python; 90 min cap. |
| `container-runtime.yml` | yes | yes | yes | yes | KEEP | Scope-aware real container tests, image/config scans and fail-closed container-gate. Distinct from Helm and source checks. | Docker, Python, image security scan; 5/60/5 min caps. |
| `core-http-benchmark.yml` | yes | yes | yes | yes | KEEP | Database-authoritative Core HTTP and ledger benchmark; separate performance/evidence path from long-ledger offline benchmark. | PostgreSQL, Rust, Python, artifact; 30 min cap. |
| `enforce-branch-policy.yml` | yes | yes | yes | yes | KEEP | Required branch-flow check. Preserve all branch and merge-group conditions; lint correction passes branch context through env rather than direct interpolation. | GitHub event metadata; no explicit timeout. |
| `expansion-argocd-live.yml` | — | yes | yes | — | CONSOLIDATE | Actual synthetic Argo CD PostSync observation is useful on demand, not necessary on unrelated Core PRs. Same steps and cleanup moved to manual argocd job. | Pinned kind action/node and controller dependencies; 18 min cap. |
| `expansion-backstage-dry-run.yml` | — | yes | yes | — | CONSOLIDATE | Local Backstage template dry-run confirms scaffolder integration; distinct but not a merge gate. Same locked npm/Python test moved to manual backstage job. | Node/npm, Python/PyYAML; 12 min cap. |
| `expansion-flux-live.yml` | — | yes | yes | — | CONSOLIDATE | Synthetic real Flux reconciliation and notification observation distinct from Argo, on-demand only. Preserve cleanup and diagnostics. | Pinned kind/controller dependencies; 18 min cap. |
| `expansion-terraform-mock.yml` | — | yes | yes | — | CONSOLIDATE | Provider-schema and mock-plan least-privilege fixture, no real apply. On-demand terraform job retains exact tests. | Terraform/provider install, mock plan; 12 min cap. |
| `external-integration-demos.yml` | — | — | — | yes | OPTIONAL | New explicitly selected manual-only runner for six retained examples; each selected job can fail honestly, no required context or automatic invocation. | One selected isolated job; 12–45 min caps; no secrets or write permissions. |
| `formal-invariants.yml` | yes | yes | yes | yes | KEEP | Bounded TLC invariants, PostgreSQL refinement/schema checks and map mutation controls; architectural guarantee beyond empirical tests. | Pinned TLC download/checksum, JVM, Python; 10 min cap. |
| `github-attested-promotion-demo.yml` | — | yes | yes | — | REMOVE | Historical synthetic two-artifact promotion demonstration; only a push on a deleted named demo branch. No internal callers or required checks. Preserve example and report; keyless signing, release provenance and reusable distinct-repo dry run retain the active assurance paths. | GitHub attestations/OIDC, artifact transport, PostgreSQL/Rust/Python; 8 + 30 min caps. |
| `grafana-integration.yml` | — | yes | yes | — | CONSOLIDATE | Useful real local scrape/dashboard demonstration but not needed on ordinary runtime changes: portable runtime observability contract still runs. Same compose smoke and cleanup moved to manual grafana job. | Compose Core/PostgreSQL/Prometheus/Grafana; 45 min cap. |
| `helm-kind.yml` | yes | yes | yes | yes | KEEP | Supported Helm packaging, disposable cluster readiness and operator doctor; distinct from controller demos. Correct string-key expression for PostgreSQL dynamic port. | Helm/kind/Docker, PostgreSQL; 40 min cap. |
| `huggingface-live.yml` | yes | yes | yes | — | CONSOLIDATE | Public Hub evaluation with CPU dependencies is an optional read-only example, not product/runtime correctness. Remove periodic schedule; same evaluation moved to manual huggingface job. | Public Hub model, PyTorch CPU/Python package download; 20 min cap. |
| `hybrid-crypto.yml` | — | yes | yes | yes | KEEP | Rust/Python hybrid export signature interoperability protects cryptographic verification. | Rust/Python; 30 min cap. |
| `independent-reproducible-build.yml` | yes | yes | yes | yes | KEEP | Independent host builders compare deterministic artifacts; unlike reproducibility-ci pinned container toolchain, covers different independent environment. | Two clean Rust/Python builders plus compare; no explicit job caps. |
| `keyless-signing-ci.yml` | yes | yes | yes | yes | KEEP | PR signing verification including identity/source/digest negative controls; not redundant with operator-only release provenance. | Rust/Python, SBOM, GitHub attestations/OIDC; 45/20/20 min caps. |
| `kind-runtime-image-observation.yml` | — | yes | yes | yes | OPTIONAL | Unique exact OCI manifest-to-running-Pod observation, branch-only demo documented by its example. Branch currently absent; no standard PR/scheduled cost. Retain the source and identity-sensitive recipe, do not repurpose its trigger. | GitHub attestations, Go, kind, Docker registry, PostgreSQL/Rust/Python; 8+30 min. |
| `langfuse-v4-one-shot.yml` | — | yes | yes | — | REMOVE | One-time PR synchronize job pinned to historical before SHA and exact branch. Self-hosted readback evidence is archived; local portable OTLP wire smoke and examples remain unchanged. | Docker Compose/self-hosted Langfuse; 18 min cap, explicit disposable storage checks. |
| `lean-authorization.yml` | — | yes | yes | yes | KEEP | Lean authorization abstraction proof check independent of executable/TLC model. | Pinned Lean download/check, 10 min cap. |
| `ledger-verification-benchmark.yml` | yes | yes | yes | yes | KEEP | Production Rust verifier benchmark with controlled sizes, not HTTP path or external demo. | Rust, artifact; 30 min cap. |
| `local-quickstart.yml` | — | yes | yes | yes | KEEP | Supported one-command local deployment quickstart and cleanup; validates product usability not third-party adoption. | Disposable local Docker Compose/Core; 30 min cap. |
| `multi-host-postgres-ci.yml` | yes | yes | yes | yes | KEEP | Multi-process and failure recovery/durability checks, schema invariants, fencing, separate containers; complements narrower PostgreSQL SDK tests. | PostgreSQL, etcd, Docker, Rust/Python; 5/45/5 min caps. |
| `oss-developer-experience.yml` | yes | yes | yes | yes | KEEP | Required readiness/SDK/Cursor/check JSON artifact gate. | Python SDK and readiness tooling; no explicit timeout. |
| `postgres-integration.yml` | yes | yes | yes | yes | KEEP | PostgreSQL-backed authorization and distributed safety/SDK tests with no-skip gate, plus security/type checks. Different coverage from multi-host. | PostgreSQL service, Python/uv, Bandit; 20/10 min caps. |
| `publish-mcp-registry.yml` | — | yes | yes | yes | OPTIONAL | Supported registry listing publication, manual owner release action, not an experiment or PR gate. No dispatch in this audit. | Registry publisher and GitHub identity; 5 min cap. |
| `python-aigov.yml` | yes | yes | yes | yes | KEEP | Required Python smoke and namespace checks, complements installed wheel integration. | Python SDK; 15 min cap. |
| `release-provenance.yml` | yes | yes | yes | yes | KEEP | Manual release candidate build, SBOM/digests and keyless provenance; mandatory provenance path, not demo. | Rust/Python, GitHub attestations/OIDC; 45/20 min caps. |
| `release-validation.yml` | yes | yes | yes | yes | KEEP | Nightly/tag/main release suite, full Rust/Python, enterprise readiness and artifact packaging dry run. Essential release coverage. | Rust/Python/Node, PostgreSQL 16, etcd, Docker; 150/90 min caps. |
| `reproducibility-ci.yml` | yes | yes | yes | yes | KEEP | Pinned-container independent builds including OCI exports and wheel/sdist comparison. Not equivalent to independent host builders. | Two Rust/container builders, Docker/OCI, artifact compare; 60 min per build + 15 min. |
| `reusable-attested-image-dry-run.yml` | — | yes | yes | yes | OPTIONAL | Workflow_call only; purpose explicitly distinct-repository downstream verification using pinned Core fixture. No internal caller observed; unknown external callers cannot be ruled out. Retain public callable contract; no autonomous CI resource use. | Artifact download, GitHub attestation read, PostgreSQL/Rust/Python; 30 min cap. |
| `security.yml` | yes | yes | yes | yes | KEEP | Required security-gate aggregates secret, dependency, Dependabot config, Cargo and pip security auditing. | Gitleaks, Trivy, Cargo/pip audit; gate 5 min, scan jobs no explicit caps. |
| `staging-deploy.yml` | yes | yes | yes | yes | KEEP | Supported manual deployment with preflight, build/tests, publish digest, deploy and record. No deployment here. Removed only unused build output reference; actual publish digest retained. | Docker GHCR and authorized staging environment, 10/60/30/30/5 min caps. |
| `staging-policy-verify.yml` | yes | yes | yes | yes | KEEP | Local simulation and conditionally manual live-staging policy verification; different boundary from external experiments. | Rust/Python, local and authorized staging endpoint; 30/10 min caps. |
| `sync-huggingface-space.yml` | yes | yes | yes | yes | OPTIONAL | Manual-only static evidence viewer publication, OIDC claims bound to this workflow filename and prepublication verifier. Keep separate from read-only demo; no dispatch or publication. | Python/Node, Hugging Face CLI/OIDC; 10 min cap. |

## Trigger matrix (current files, plus pre-cleanup retired entries)

All triggers, job IDs, runners and configured per-job timeouts were extracted from the workflow YAML; “default” means no explicit cap. For files unchanged across main/staging the staging row applies; main variants are shown separately below. Scope jobs and path lists retain their current conservative behavior.

| Workflow | Staging/#742 before | Candidate after | Jobs / runner / timeout after (before for retired) |
|---|---|---|---|
| `action-core-compatibility.yml` | pull_request (branches=staging; paths=6 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=6 patterns (see detailed filters)); workflow_dispatch | composite [ubuntu-latest; 30m] |
| `action-effect-smoke.yml` | pull_request (paths=4 patterns (see detailed filters)); workflow_dispatch | pull_request (paths=4 patterns (see detailed filters)); workflow_dispatch | verify [ubuntu-24.04; 12m]; loopback-oci [ubuntu-24.04; 10m] |
| `agent-reference.yml` | merge_group (types=checks_requested); pull_request (branches=main,staging); push (branches=main,staging); schedule (23 4 * * *); workflow_dispatch | merge_group (types=checks_requested); pull_request (branches=main,staging); push (branches=main,staging); schedule (23 4 * * *); workflow_dispatch | scope [ubuntu-latest; 5m]; build-release-core [ubuntu-latest; 30m]; in-process [ubuntu-latest; 20m]; core-service [ubuntu-latest; 45m]; customer-pilot [ubuntu-latest; 45m]; crash-consistency [ubuntu-latest; 45m]; sdk-wheel [ubuntu-latest; 45m]; integration-gate [ubuntu-latest; 5m] |
| `aigov-ci.yml` | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | aigov-core-portable [ubuntu-latest; 15m] |
| `aigov-smoke.yml` | workflow_dispatch (inputs=aigov_run_id) | workflow_dispatch (inputs=aigov_run_id) | aigov-synthetic-smoke [ubuntu-latest; defaultm] |
| `aionara-offline.yml` | pull_request (paths=2 patterns (see detailed filters)) | removed | integration [ubuntu-latest; 45m] |
| `cla-audit.yml` | pull_request_target (types=opened,reopened,synchronize,ready_for_review; branches=staging); workflow_dispatch (inputs=pr_number) | pull_request_target (types=opened,reopened,synchronize,ready_for_review; branches=staging); workflow_dispatch (inputs=pr_number) | trusted-shadow [ubuntu-latest; 5m] |
| `cla-enforcement.yml` | merge_group (types=checks_requested); pull_request_target (types=opened,reopened,synchronize,ready_for_review; branches=staging,main); issue_comment (types=created); workflow_dispatch (inputs=pr_number) | merge_group (types=checks_requested); pull_request_target (types=opened,reopened,synchronize,ready_for_review; branches=staging,main); issue_comment (types=created); workflow_dispatch (inputs=pr_number) | cla [ubuntu-latest; 10m] |
| `compliance.yml` | pull_request (branches=main,staging); merge_group (types=checks_requested); workflow_dispatch | pull_request (branches=main,staging); merge_group (types=checks_requested); workflow_dispatch | changes [ubuntu-latest; defaultm]; reports_present [ubuntu-latest; defaultm]; report_gate [ubuntu-latest; defaultm]; report_content [ubuntu-latest; defaultm]; make_verify [ubuntu-latest; 25m]; evidence_pack [ubuntu-latest; 20m]; upload_evidence_packs [ubuntu-latest; defaultm]; compliance-gate [ubuntu-latest; 5m] |
| `concurrent-isolation-ci.yml` | pull_request (branches=staging); push (tags=v*); schedule (17 3 * * *); workflow_dispatch | pull_request (branches=staging); push (tags=v*); schedule (17 3 * * *); workflow_dispatch | stress [ubuntu-24.04; 90m] |
| `container-runtime.yml` | merge_group (types=checks_requested); pull_request (branches=staging); push (branches=main,staging); workflow_dispatch | merge_group (types=checks_requested); pull_request (branches=staging); push (branches=main,staging); workflow_dispatch | scope [ubuntu-latest; 5m]; container-runtime [ubuntu-latest; 60m]; container-gate [ubuntu-latest; 5m] |
| `core-http-benchmark.yml` | pull_request (branches=staging; paths=12 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=12 patterns (see detailed filters)); workflow_dispatch | benchmark [ubuntu-latest; 30m] |
| `enforce-branch-policy.yml` | merge_group (types=checks_requested); pull_request (types=opened,reopened,synchronize,edited,ready_for_review; branches=main,staging); workflow_dispatch | merge_group (types=checks_requested); pull_request (types=opened,reopened,synchronize,edited,ready_for_review; branches=main,staging); workflow_dispatch | enforce-branch-policy [ubuntu-latest; defaultm] |
| `expansion-argocd-live.yml` | pull_request (branches=staging,main; paths=3 patterns (see detailed filters)) | removed | argocd-live [ubuntu-latest; 18m] |
| `expansion-backstage-dry-run.yml` | pull_request (branches=staging,main; paths=2 patterns (see detailed filters)) | removed | backstage-dry-run [ubuntu-latest; 12m] |
| `expansion-flux-live.yml` | pull_request (branches=staging,main; paths=3 patterns (see detailed filters)) | removed | flux-live [ubuntu-latest; 18m] |
| `expansion-terraform-mock.yml` | pull_request (branches=staging,main; paths=2 patterns (see detailed filters)) | removed | terraform-mock [ubuntu-latest; 12m] |
| `external-integration-demos.yml` | — | workflow_dispatch (inputs=integration) | cpu-demo [ubuntu-latest; 20m]; argocd-live [ubuntu-latest; 18m]; flux-live [ubuntu-latest; 18m]; backstage-dry-run [ubuntu-latest; 12m]; terraform-mock [ubuntu-latest; 12m]; compose-smoke [ubuntu-latest; 45m] |
| `formal-invariants.yml` | pull_request (branches=staging; paths=17 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=17 patterns (see detailed filters)); workflow_dispatch | tlc [ubuntu-latest; 10m] |
| `github-attested-promotion-demo.yml` | push (branches=feat/github-attested-promotion-demo; paths=2 patterns (see detailed filters)) | removed | attest [ubuntu-latest; 8m]; prove [ubuntu-latest; 30m] |
| `grafana-integration.yml` | pull_request (branches=staging; paths=7 patterns (see detailed filters)); workflow_dispatch | removed | compose-smoke [ubuntu-latest; 45m] |
| `helm-kind.yml` | workflow_dispatch; push (paths=7 patterns (see detailed filters)) | workflow_dispatch; push (paths=7 patterns (see detailed filters)) | kind [ubuntu-24.04; 40m] |
| `huggingface-live.yml` | schedule (41 6 * * 1); workflow_dispatch | removed | cpu-demo [ubuntu-latest; 20m] |
| `hybrid-crypto.yml` | pull_request (branches=main,staging); workflow_dispatch | pull_request (branches=main,staging); workflow_dispatch | interop [ubuntu-latest; 30m] |
| `independent-reproducible-build.yml` | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | independent-build [ubuntu-24.04; defaultm]; compare [ubuntu-24.04; defaultm] |
| `keyless-signing-ci.yml` | pull_request (branches=staging; paths=8 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=8 patterns (see detailed filters)); workflow_dispatch | build [ubuntu-24.04; 45m]; attest [ubuntu-24.04; 20m]; verify [ubuntu-24.04; 20m] |
| `kind-runtime-image-observation.yml` | push (branches=feat/kind-observed-oci-manifest-demo; paths=2 patterns (see detailed filters)) | push (branches=feat/kind-observed-oci-manifest-demo; paths=2 patterns (see detailed filters)) | attest [ubuntu-24.04; 8m]; compare [ubuntu-24.04; 30m] |
| `langfuse-v4-one-shot.yml` | pull_request (types=synchronize; branches=staging; paths=1 patterns (see detailed filters)) | removed | readback [ubuntu-latest; 18m] |
| `lean-authorization.yml` | pull_request (branches=staging; paths=2 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=2 patterns (see detailed filters)); workflow_dispatch | lean [ubuntu-latest; 10m] |
| `ledger-verification-benchmark.yml` | pull_request (branches=staging; paths=3 patterns (see detailed filters)); workflow_dispatch (inputs=record_counts,iterations) | pull_request (branches=staging; paths=3 patterns (see detailed filters)); workflow_dispatch (inputs=record_counts,iterations) | ledger-verification [ubuntu-latest; 30m] |
| `local-quickstart.yml` | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | quickstart [ubuntu-latest; 30m] |
| `multi-host-postgres-ci.yml` | pull_request (branches=staging); push (branches=main,staging); workflow_dispatch | pull_request (branches=staging); push (branches=main,staging); workflow_dispatch | scope [ubuntu-latest; 5m]; multi-host-postgres [ubuntu-24.04; 45m]; multi-host-gate [ubuntu-latest; 5m] |
| `oss-developer-experience.yml` | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | oss-developer-experience-checks [ubuntu-latest; defaultm] |
| `postgres-integration.yml` | push (branches=main,staging; paths=5 patterns (see detailed filters)); pull_request (branches=main,staging; paths=4 patterns (see detailed filters)) | push (branches=main,staging; paths=5 patterns (see detailed filters)); pull_request (branches=main,staging; paths=4 patterns (see detailed filters)) | postgres-integration [ubuntu-latest; 20m]; security-lint [ubuntu-latest; 10m] |
| `publish-mcp-registry.yml` | workflow_dispatch | workflow_dispatch | publish [ubuntu-24.04; 5m] |
| `python-aigov.yml` | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch | python-smoke [ubuntu-latest; 15m] |
| `release-provenance.yml` | workflow_dispatch | workflow_dispatch | build [ubuntu-24.04; 45m]; attest [ubuntu-24.04; 20m] |
| `release-validation.yml` | schedule (17 2 * * *); pull_request (branches=main; paths=8 patterns (see detailed filters)); workflow_dispatch; push (tags=v*) | schedule (17 2 * * *); pull_request (branches=main; paths=8 patterns (see detailed filters)); workflow_dispatch; push (tags=v*) | release-validation [ubuntu-24.04; 150m]; release-artifacts [ubuntu-latest; 90m] |
| `reproducibility-ci.yml` | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=5 patterns (see detailed filters)); workflow_dispatch | build [ubuntu-24.04; 60m]; compare [ubuntu-24.04; 15m] |
| `reusable-attested-image-dry-run.yml` | workflow_call | workflow_call | verify [ubuntu-latest; 30m] |
| `security.yml` | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch; schedule (0 3 * * 1, 30 3 * * 1) | merge_group (types=checks_requested); pull_request (branches=main,staging); workflow_dispatch; schedule (0 3 * * 1, 30 3 * * 1) | secret-scan [ubuntu-latest; defaultm]; dependency-scan [ubuntu-latest; defaultm]; dependabot-config [ubuntu-latest; defaultm]; cargo-audit [ubuntu-latest; defaultm]; pip-audit [ubuntu-latest; defaultm]; security-gate [ubuntu-latest; 5m] |
| `staging-deploy.yml` | workflow_dispatch (inputs=commit_sha) | workflow_dispatch (inputs=commit_sha) | preflight [ubuntu-latest; 10m]; build [ubuntu-latest; 60m]; publish [ubuntu-latest; 30m]; deploy [ubuntu-latest; 30m]; record [ubuntu-latest; 5m] |
| `staging-policy-verify.yml` | pull_request (branches=staging; paths=7 patterns (see detailed filters)); workflow_dispatch | pull_request (branches=staging; paths=7 patterns (see detailed filters)); workflow_dispatch | local-simulation [ubuntu-latest; 30m]; live-staging [ubuntu-latest; 10m] |
| `sync-huggingface-space.yml` | workflow_dispatch (inputs=space_id) | workflow_dispatch (inputs=space_id) | sync [ubuntu-latest; 10m] |

### Main branch variants (different YAML from staging)

| File | Main triggers | Main jobs | Main action/service dependencies |
|---|---|---|---|
| `agent-reference.yml` | pull_request (branches=main,staging); push (branches=main,staging); schedule (23 4 * * *); workflow_dispatch | scope [ubuntu-latest; 5m]; build-release-core [ubuntu-latest; 30m]; in-process [ubuntu-latest; 20m]; core-service [ubuntu-latest; 45m]; customer-pilot [ubuntu-latest; 45m]; crash-consistency [ubuntu-latest; 45m]; sdk-wheel [ubuntu-latest; 45m]; integration-gate [ubuntu-latest; 5m] | actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:18-alpine |
| `aigov-ci.yml` | pull_request (branches=main,staging); workflow_dispatch | aigov-core-portable [ubuntu-latest; 15m] | Swatinem/rust-cache, actions/checkout, actions/setup-python, dtolnay/rust-toolchain, helm/kind-action |
| `cla-enforcement.yml` | pull_request_target (types=opened,reopened,synchronize,ready_for_review; branches=staging,main); issue_comment (types=created); workflow_dispatch (inputs=pr_number) | cla [ubuntu-latest; 10m] | actions/checkout |
| `compliance.yml` | pull_request (branches=main,staging); workflow_dispatch | changes [ubuntu-latest; defaultm]; reports_present [ubuntu-latest; defaultm]; report_gate [ubuntu-latest; defaultm]; report_content [ubuntu-latest; defaultm]; make_verify [ubuntu-latest; 25m]; evidence_pack [ubuntu-latest; 20m]; upload_evidence_packs [ubuntu-latest; defaultm]; compliance-gate [ubuntu-latest; 5m] | actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain |
| `container-runtime.yml` | pull_request (branches=staging); push (branches=main,staging); workflow_dispatch | scope [ubuntu-latest; 5m]; container-runtime [ubuntu-latest; 60m]; container-gate [ubuntu-latest; 5m] | actions/checkout, actions/setup-python, actions/upload-artifact, aquasecurity/trivy-action |
| `enforce-branch-policy.yml` | pull_request (types=opened,reopened,synchronize,edited,ready_for_review; branches=main,staging); workflow_dispatch | enforce-branch-policy [ubuntu-latest; defaultm] | runner shell/tooling |
| `helm-kind.yml` | workflow_dispatch; push (paths=5 patterns (see detailed filters)) | kind [ubuntu-24.04; 40m] | actions/checkout, helm/kind-action |
| `oss-developer-experience.yml` | pull_request (branches=main,staging); workflow_dispatch | oss-developer-experience-checks [ubuntu-latest; defaultm] | actions/checkout, actions/setup-python, actions/upload-artifact |
| `python-aigov.yml` | pull_request (branches=main,staging); workflow_dispatch | python-smoke [ubuntu-latest; 15m] | actions/checkout, actions/setup-python |
| `security.yml` | pull_request (branches=main,staging); workflow_dispatch; schedule (0 3 * * 1, 30 3 * * 1) | secret-scan [ubuntu-latest; defaultm]; dependency-scan [ubuntu-latest; defaultm]; dependabot-config [ubuntu-latest; defaultm]; cargo-audit [ubuntu-latest; defaultm]; pip-audit [ubuntu-latest; defaultm]; security-gate [ubuntu-latest; 5m] | actions/checkout, actions/setup-python, aquasecurity/trivy-action, dtolnay/rust-toolchain |

### Exact path filters by event (before and retained after)

- `action-core-compatibility.yml` / `pull_request.paths` (unchanged): `action.yml`, `.github/actions/aigov-check/action.yml`, `.github/workflows/action-core-compatibility.yml`, `python/**`, `docker-compose.yml`, `Dockerfile`
- `action-effect-smoke.yml` / `pull_request.paths` (unchanged): `.github/workflows/action-effect-smoke.yml`, `examples/action-effect-verification/public-tests/oci-roundtrip.sh`, `examples/action-effect-verification/workflows/tools/observe-release.py`, `examples/action-effect-verification/workflows/tests/smoke_observe_kind.sh`
- `aionara-offline.yml` / `pull_request.paths` (removed): `examples/integrations/aionara/**`, `.github/workflows/aionara-offline.yml`
- `core-http-benchmark.yml` / `pull_request.paths` (unchanged): `scripts/benchmark_core_http.py`, `rust/src/pg_ledger.rs`, `rust/tests/pg_ledger_pg.rs`, `rust/tests/common/**`, `rust/migrations/**`, `.github/workflows/core-http-benchmark.yml`, `scripts/verify_benchmark_ledger.py`, `scripts/test_verify_benchmark_ledger.py`, `scripts/verify_offline_checkpoint.py`, `scripts/test_verify_offline_checkpoint.py`, `scripts/checkpoint_attestation.py`, `scripts/test_checkpoint_attestation.py`
- `expansion-argocd-live.yml` / `pull_request.paths` (removed): `.github/workflows/expansion-argocd-live.yml`, `examples/integrations/expansion/observer.py`, `examples/integrations/expansion/argocd/**`
- `expansion-backstage-dry-run.yml` / `pull_request.paths` (removed): `.github/workflows/expansion-backstage-dry-run.yml`, `examples/integrations/expansion/backstage/**`
- `expansion-flux-live.yml` / `pull_request.paths` (removed): `.github/workflows/expansion-flux-live.yml`, `examples/integrations/expansion/observer.py`, `examples/integrations/expansion/flux/live/**`
- `expansion-terraform-mock.yml` / `pull_request.paths` (removed): `.github/workflows/expansion-terraform-mock.yml`, `examples/integrations/expansion/terraform/**`
- `formal-invariants.yml` / `pull_request.paths` (unchanged): `formal/**`, `scripts/formal/**`, `scripts/render_approval_ledger_tlc.py`, `scripts/check_pg_refinement_map.py`, `scripts/check_pg_schema_invariants.py`, `python/tests/test_pg_refinement_map.py`, `rust/src/pg_ledger.rs`, `rust/src/fencing.rs`, `rust/src/execution_authorization.rs`, `rust/src/aigov_api.rs`, `rust/src/policy_*.rs`, `rust/migrations/**`, `python/aigov_py/fencing_authority.py`, `python/aigov_py/failover.py`, `python/aigov_py/fenced_target.py`, `python/aigov_py/trusted/**`, `.github/workflows/formal-invariants.yml`
- `github-attested-promotion-demo.yml` / `push.paths` (removed): `.github/workflows/github-attested-promotion-demo.yml`, `examples/integrations/github-build-provenance/**`
- `grafana-integration.yml` / `pull_request.paths` (removed): `examples/observability/grafana/**`, `tests/test_grafana_integration.py`, `rust/src/runtime_metrics.rs`, `rust/src/http_observability.rs`, `docker-compose.yml`, `Dockerfile`, `.github/workflows/grafana-integration.yml`
- `helm-kind.yml` / `push.paths` (unchanged): `deployments/helm/**`, `examples/operations-starter/helm/**`, `examples/operations-starter/ops.py`, `scripts/helm/**`, `Dockerfile`, `rust/**`, `.github/workflows/helm-kind.yml`
- `independent-reproducible-build.yml` / `pull_request.paths` (unchanged): `Cargo.lock`, `rust/**`, `python/**`, `scripts/repack_sdist_deterministic.py`, `.github/workflows/independent-reproducible-build.yml`
- `keyless-signing-ci.yml` / `pull_request.paths` (unchanged): `rust/src/**`, `rust/Cargo.lock`, `python/pyproject.toml`, `python/aigov_py/**`, `scripts/release/**`, `scripts/sbom/**`, `scripts/repack_sdist_deterministic.py`, `.github/workflows/keyless-signing-ci.yml`
- `kind-runtime-image-observation.yml` / `push.paths` (unchanged): `.github/workflows/kind-runtime-image-observation.yml`, `examples/integrations/kubernetes-runtime-image/**`
- `langfuse-v4-one-shot.yml` / `pull_request.paths` (removed): `.github/workflows/langfuse-v4-one-shot.yml`
- `lean-authorization.yml` / `pull_request.paths` (unchanged): `formal/lean/**`, `.github/workflows/lean-authorization.yml`
- `ledger-verification-benchmark.yml` / `pull_request.paths` (unchanged): `.github/workflows/ledger-verification-benchmark.yml`, `rust/tests/long_ledger_benchmark.rs`, `rust/src/verify_chain.rs`
- `local-quickstart.yml` / `pull_request.paths` (unchanged): `scripts/quickstart-local.sh`, `.github/workflows/local-quickstart.yml`, `examples/basic-runtime-client/**`, `docker-compose.yml`, `Dockerfile`
- `postgres-integration.yml` / `push.paths` (unchanged): `benchmarks/agent-verification/**`, `benchmarks/openai-agents-integration/**`, `python/tests/test_postgres_integration.py`, `python/tests/test_distributed_safety.py`, `.github/workflows/postgres-integration.yml`
- `postgres-integration.yml` / `pull_request.paths` (unchanged): `benchmarks/agent-verification/**`, `benchmarks/openai-agents-integration/**`, `python/tests/test_postgres_integration.py`, `python/tests/test_distributed_safety.py`
- `release-validation.yml` / `pull_request.paths` (unchanged): `.github/workflows/**`, `rust/**`, `python/**`, `scripts/**`, `dashboard/**`, `Makefile`, `CHANGELOG.md`, `Dockerfile`
- `reproducibility-ci.yml` / `pull_request.paths` (unchanged): `rust/**`, `python/**`, `scripts/repack_sdist_deterministic.py`, `Dockerfile`, `.github/workflows/reproducibility-ci.yml`
- `staging-policy-verify.yml` / `pull_request.paths` (unchanged): `rust/src/**`, `rust/tests/tb_*.rs`, `rust/tests/common/**`, `python/aigov_py/policy_bundle_signing.py`, `python/tests/test_staging_policy_verify.py`, `scripts/staging_policy_verify.py`, `.github/workflows/staging-policy-verify.yml`
- MAIN variant `helm-kind.yml` / `push.paths`: `deployments/helm/**`, `scripts/helm/**`, `Dockerfile`, `rust/**`, `.github/workflows/helm-kind.yml`

### Action and service dependency inventory (staging/#742 before, candidate if new)

| File | Referenced actions / service images (versions remain as in source) |
|---|---|
| `action-core-compatibility.yml` | ./, ./.github/actions/aigov-check, actions/checkout, actions/setup-python |
| `action-effect-smoke.yml` | actions/checkout, actions/upload-artifact, helm/kind-action |
| `agent-reference.yml` | actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:18-alpine |
| `aigov-ci.yml` | Swatinem/rust-cache, actions/checkout, actions/setup-python, dtolnay/rust-toolchain, helm/kind-action |
| `aigov-smoke.yml` | actions/checkout, actions/setup-python |
| `aionara-offline.yml` | actions/checkout, actions/setup-python, service postgres:16-alpine |
| `cla-audit.yml` | actions/checkout |
| `cla-enforcement.yml` | actions/checkout |
| `compliance.yml` | actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain |
| `concurrent-isolation-ci.yml` | actions/checkout, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain |
| `container-runtime.yml` | actions/checkout, actions/setup-python, actions/upload-artifact, aquasecurity/trivy-action |
| `core-http-benchmark.yml` | actions/checkout, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:18-alpine |
| `enforce-branch-policy.yml` | runner shell/tooling |
| `expansion-argocd-live.yml` | actions/checkout, helm/kind-action |
| `expansion-backstage-dry-run.yml` | actions/checkout, actions/setup-node, actions/setup-python |
| `expansion-flux-live.yml` | actions/checkout, helm/kind-action |
| `expansion-terraform-mock.yml` | actions/checkout, hashicorp/setup-terraform |
| `external-integration-demos.yml` | actions/checkout, actions/setup-node, actions/setup-python, hashicorp/setup-terraform, helm/kind-action |
| `formal-invariants.yml` | actions/checkout, actions/upload-artifact |
| `github-attested-promotion-demo.yml` | actions/attest-build-provenance, actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:18 |
| `grafana-integration.yml` | actions/checkout |
| `helm-kind.yml` | actions/checkout, helm/kind-action, service postgres:17-alpine |
| `huggingface-live.yml` | actions/checkout, actions/setup-python |
| `hybrid-crypto.yml` | actions/checkout, actions/setup-python, dtolnay/rust-toolchain |
| `independent-reproducible-build.yml` | actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain |
| `keyless-signing-ci.yml` | actions/attest-build-provenance, actions/checkout, actions/download-artifact, actions/upload-artifact |
| `kind-runtime-image-observation.yml` | actions/attest-build-provenance, actions/checkout, actions/download-artifact, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, helm/kind-action, service postgres:18@sha256:768da55bc59463b98ff61568830df30af8bd092a37cd58b96de65ce3ceb8b2a1 |
| `langfuse-v4-one-shot.yml` | actions/checkout, actions/setup-python, dtolnay/rust-toolchain |
| `lean-authorization.yml` | actions/checkout |
| `ledger-verification-benchmark.yml` | actions/checkout, actions/upload-artifact, dtolnay/rust-toolchain |
| `local-quickstart.yml` | actions/checkout |
| `multi-host-postgres-ci.yml` | Swatinem/rust-cache, actions/checkout, actions/setup-python, dtolnay/rust-toolchain |
| `oss-developer-experience.yml` | actions/checkout, actions/setup-python, actions/upload-artifact |
| `postgres-integration.yml` | actions/checkout, actions/setup-python, service postgres:16-alpine |
| `publish-mcp-registry.yml` | actions/checkout |
| `python-aigov.yml` | actions/checkout, actions/setup-python |
| `release-provenance.yml` | actions/attest-build-provenance, actions/checkout, actions/download-artifact, actions/upload-artifact |
| `release-validation.yml` | Swatinem/rust-cache, actions/checkout, actions/setup-node, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:16 |
| `reproducibility-ci.yml` | actions/checkout, actions/download-artifact, actions/upload-artifact |
| `reusable-attested-image-dry-run.yml` | actions/checkout, actions/download-artifact, actions/setup-python, dtolnay/rust-toolchain, service postgres:18@sha256:768da55bc59463b98ff61568830df30af8bd092a37cd58b96de65ce3ceb8b2a1 |
| `security.yml` | actions/checkout, actions/setup-python, aquasecurity/trivy-action, dtolnay/rust-toolchain |
| `staging-deploy.yml` | actions/checkout, actions/upload-artifact |
| `staging-policy-verify.yml` | Swatinem/rust-cache, actions/checkout, actions/setup-python, actions/upload-artifact, dtolnay/rust-toolchain, service postgres:18-alpine |
| `sync-huggingface-space.yml` | actions/checkout, actions/setup-node, actions/setup-python |

## Required-check dependency matrix

Readback of repository rulesets [Protect main (18716261)](https://github.com/AIGovDev/aigov-core/rules/18716261) and [Protect staging (18716264)](https://github.com/AIGovDev/aigov-core/rules/18716264). Both enforce strict status checks, pull requests, deletion/non-fast-forward restrictions. Staging also has ALLGREEN squash merge queue with 60-minute response timeout. Legacy branch-protection REST endpoints returned HTTP 403 (integration lacks administration permission), so independent legacy or organization-level policies are not asserted absent. No ruleset modification performed.

| Required check | Source | main | staging | Candidate impact |
|---|---|---|---|---|
| aigov-core-portable | aigov-ci.yml | yes | yes | unchanged |
| CLA / agreement | cla-enforcement.yml (status posted by first-party CLA) | yes | yes | unchanged |
| python-smoke | python-aigov.yml | — | yes | unchanged |
| oss-developer-experience-checks | oss-developer-experience.yml | — | yes | unchanged |
| enforce-branch-policy | enforce-branch-policy.yml | — | yes | same branch/queue conditions; safe env passing |
| compliance-gate | compliance.yml | — | yes | unchanged |
| integration-gate | agent-reference.yml | — | yes | unchanged |
| security-gate | security.yml | — | yes | unchanged |

All seven ordinary PR/merge-group job definitions keep their exact IDs and unfiltered PR trigger. CLA keeps trusted pull_request_target and merge-group events. No retired job appears in either observed ruleset. Before merging, an administrator should verify there are no additional legacy or inherited required contexts; if there are, stop rather than bypass them. No administrative action is indicated by the observed rulesets.

## Historical evidence and cross-references

- AIONARA [archived report](aionara-offline-integration.md), Langfuse [archived report](langfuse-v4-otlp-reference.md), [GitHub demo report](github-attested-promotion-demo.md), [Grafana report](grafana-integration-verification.md), [GitOps controller evidence](gitops-controller-evidence.md), and [readback integration reports](huggingface-live-validation.md) stay byte-identical. Git history retains all workflows and earlier execution records. These records are historical, not new validation.
- The AIONARA and one-shot Langfuse examples remain runnable locally. The Core portable Langfuse loopback wire check is unchanged. No use of third-party production credentials or services is authorized by this PR.
- The reusable attested dry run [documented interface](reusable-attested-image-dry-run.md) is intentionally retained: no local callers found and external callers cannot be enumerated reliably. Both branch-only demo refs checked with git ls-remote were absent; the kind observation remains an opt-in historical recipe with unique provenance-to-runtime coverage.
- Active checklist updated to direct readers to the new manual workflow. Earlier reports and the historical CLA migration narrative retain their date-specific descriptions. No local Markdown link to a removed workflow was found. All same-repository reusable job references remain resolvable; no production/release workflow calls a retired file.
- Manual dispatch becomes available from the default branch after ordinary reviewed staging-to-main promotion. Until then main remains unchanged and its weekly Hugging Face schedule can still run. Do not disable workflows via repository settings or bypass branch protection.

## Evaluation gate

- Local exact staging checkout; all candidate workflow YAML parsed and actionlint 1.7.7 passed (exit 0). Main baseline actionlint reported two pre-existing diagnostics; staging/#742 baseline reported three: branch context interpolation, numeric service port key, and unused undefined build output. Fixed in the candidate without changing branch policy conditions, PostgreSQL doctor, publish digest or deployment triggers. Main remains unchanged until reviewed promotion.
- Repository regression checks: aggregate gates 10/10; component scope 29/29; compliance change flags 8/8; CLA workflow security guard PASS; Grafana static checks 2/2; external unit group 46/46 including 6 new static trigger/required-context regressions. None launches a third-party live integration. Only local/synthetic/static validation has been performed.
- Local report-heading gate, repository Markdown links/symlinks, and git diff --check all passed. All six migrated job bodies were compared structurally to their prior exact YAML: identical apart from selection guards and checkout credential hardening.
- Manual workflow has exactly six finite choices and six corresponding isolated jobs with read-only permissions, pinned checkout and no credential persistence. No job can run on a standard PR. Existing mandatory local Core integrations and their checks are unmodified; no phase 4 or architectural closure claim follows from CI lint.
- Independent remote readback of both branches: [cleanup 888857b](https://github.com/AIGovDev/aigov-core/commit/888857b289f90b94f77e01a83012ce33a4e61fdd) and [migration incorporation 01f85ad](https://github.com/AIGovDev/aigov-core/commit/01f85adb99a7ed71da968a68a61771e80c04bc22). Migration incorporation has both prior migration and cleanup parents, identical 35-workflow inventory, no extra changes beyond the 16 paths audited, 3,214 unchanged blobs and the authoritative approval HTTP contract unchanged. Fresh Git worktrees of both commits passed actionlint, the six trigger/required-context regression tests, CLA workflow guard, report headings and repository Markdown links. This follow-up only records the evidence in the report.
- Actual hosted merge-group and CI results on the new SHA are pending. Full Rust/Python/PostgreSQL/runtime and live optional demos were not run locally; Docker is unavailable on this executor. Do not represent static checks as execution of integration examples.

## Human approval gate

Maintainer review and successful required checks on the final head and queue remain necessary. The cleanup does not approve any deployment or merge. PR #742 must remain open and draft until all original mandatory requirements and Phase 4 conditions have been verified independently; this change only reconciles the CI files and documentation.
