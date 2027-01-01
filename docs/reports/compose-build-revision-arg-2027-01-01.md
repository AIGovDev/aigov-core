# Local Compose build-revision arg audit (2027-01-01)

## Summary

Independent replications on issue #598 (macOS arm64 and Windows x86_64) both observed `GET /health` returning `{"build_revision":"unknown","ok":true}` for a plain `docker compose up --build` at the pinned revision `716b4be211631842e0e269fe78f4458953f6f0b4`. The cause was already recorded in `docs/reports/serde-json-rustsec-remediation-2026-12-10.md`: the root `docker-compose.yml` does not pass the `AIGOV_BUILD_REVISION` build argument, so the Dockerfile's `ARG AIGOV_BUILD_REVISION=unknown` default is compiled into the binary.

This change wires the existing argument through the local smoke Compose file and the replication protocol, and adds a small regression test so the gap cannot silently return.

## Root cause chain (verified in source)

- `Dockerfile` declares `ARG AIGOV_BUILD_REVISION=unknown` and exports it as an `ENV` for the builder stage.
- `rust/src/aigov_api.rs` exposes `option_env!("AIGOV_BUILD_REVISION")` (fallback `"unknown"`) as `build_revision` on `GET /health`.
- `.dockerignore` excludes `.git`, so the build cannot discover the checkout revision from git metadata; the build argument is the only channel.
- The root `docker-compose.yml` `build:` block set only `context` and `dockerfile`, with no `args:`, so the argument was never forwarded.
- CI and release workflows already pass the argument explicitly (`container-runtime.yml`, `helm-kind.yml`, `reproducibility-ci.yml`, `staging-deploy.yml`, `release-provenance.yml`, `keyless-signing-ci.yml`); only the local Compose smoke path omitted it.

## Files changed

| File | Change |
|------|--------|
| `docker-compose.yml` | Forward `AIGOV_BUILD_REVISION: ${AIGOV_BUILD_REVISION:-unknown}` as a build argument, with a comment showing the export command and the trust boundary. Unset keeps the previous `unknown` behavior. |
| `docs/research/independent-replication.md` | Export `AIGOV_BUILD_REVISION="$(git rev-parse HEAD)"` before the Compose build in the reference protocol, and state the expected `/health` revision plus the honest fallback interpretation. |
| `python/tests/test_repo_hygiene.py` | Add `test_local_compose_forwards_build_revision_arg`, asserting the Compose interpolation and the Dockerfile ARG declaration. |
| `docs/reports/compose-build-revision-arg-2027-01-01.md` | This report. |

## Trust boundary (unchanged)

The stamped value is self-reported build metadata. It makes `/health` useful for operator sanity checks ("did this image come from the intended checkout?") but it is **not** a provenance attestation: a local build can set the argument to any string. Source-bound attestation remains the CI keyless/Sigstore path (`keyless-signing-ci.yml`, `release-provenance.yml`) and the detached pinned checkout remains the replication trust anchor. No security, provenance, or compliance gate is weakened; when the variable is unset the image behaves exactly as before.

## Verification

Run on a Windows host with Python 3.13 and the repository's test virtual environment:

- The new regression test was executed directly against the working tree and passed (the full pytest entry point cannot start on this host because `python/tests/conftest.py` invokes the Unix-only `ps`/`fcntl` process-reaping helpers).
- `ruff check` and `ruff format --check` on `python/tests/test_repo_hygiene.py`: clean.
- `python scripts/gate_reports.py`: passed with this report present.
- `python scripts/validate_docs_links.py`: passed.
- Both edited YAML/Markdown files parse and the Compose interpolation uses the standard `${VAR:-default}` form.

Not run on this host: an actual `docker compose build` / `up` (Docker engine unavailable here). The Compose change is configuration-only and defaults to the prior behavior when the variable is unset; a hosted or contributor Docker run should confirm the stamped `/health` value end to end.

## Evaluation gate

Status: pass for the static and unit-level checks listed above. A real Docker build and hosted CI on the pull request head are the merge authority.

## Human approval gate

Status: pending maintainer review, including confirmation that the local smoke Compose file is the right place for the argument and that the self-reported-metadata caveat is stated clearly enough.

Reviewer: pending.
