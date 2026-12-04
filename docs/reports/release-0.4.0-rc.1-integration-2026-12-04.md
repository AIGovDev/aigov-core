# Release candidate 0.4.0-rc.1: integration and validation (2026-12-04)

Scope: the release candidate preparation (version `0.4.0-rc.1` in the Rust crate, its lock files, the Python package, the changelog and the pinned tests) on top of the integrated follow-up work: the CI remediation of PR #565, the compliance contract for the hardened release-promotion predicate, the read-only staging provenance verifier (T14) and the consolidated CI and security findings. Not tagged. Not published. Not deployed.

## What changed in core paths

- `rust/Cargo.toml`, `rust/Cargo.lock`, `python/pyproject.toml`: version `0.4.0-rc.1`. `tests/downstream-consumption/rust-consumer/Cargo.lock`: the path dependency entry updated to the same version so that `--locked` builds pass.
- `python/tests/test_compliance_workflow_contract.py`: the release-promotion predicate is checked in its environment-variable form (audit S-14). The behaviour is unchanged.
- `scripts/staging/verify_staging_provenance.py` with negative-control tests: a read-only verifier of a deployed revision. It contacts no platform.

## Validation

Recorded per run on the integration head; the results in this report are the ones of that head only.

## Evaluation gate

Passes for the release-candidate scope when the runs on this head succeed: the Rust and Python suites, the changelog validator, the version-pinned tests, the compliance contract, the downstream Rust smoke test. Not established by this report: the enterprise requirements that remain blocked (independent audit, separate hosts, staging provenance, production signing, the Docker storage fault). The release candidate does not claim them.

## Human approval gate

Not approved for production. This is a release candidate that is not published or tagged. Tagging, publication and production use require the owner's decision, recorded separately in the owner's acceptance decision for `0.4.0-rc.1`.
