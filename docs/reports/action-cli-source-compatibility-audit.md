# Composite Action CLI source compatibility audit

## Scope
Changes both composite definitions to install the action's own Python source instead of stale PyPI 0.2.1, preserving strict export and existing gate behavior; adds disposable actual-Core CI and updates docs. No release tags or marketplace entry modified.

## Evaluation gate
Status: preliminary local evidence; actual integration CI pending.
- Downloaded the released aigov-py 0.2.1 wheel from the package index. Its entry_points.txt declares the retired executable mapped to aigov_py.cli:main; installing it in a clean venv produced only that executable, not aigov. Source inspection confirms legacy pre-rebrand audit URL and API key names. Current source package declares aigov and version 0.4.0-rc.1. The old release therefore cannot satisfy the Action's current command/config contract.
- Prior branch validation: two YAML files, Bash syntax and six mocked argument cases passed. New source-matched CLI and both actual composite entrypoints must pass the added integration workflow before a stable release is listed. Local Docker not available; full checkout could not be cloned because TLS trust validation failed (not bypassed).

## Security assessment
Action installs its own version via GITHUB_ACTION_PATH; use a reviewed immutable SHA for consumers. setup-python pinned to the existing repository-approved commit. No weakening of export check, verdict rules, credentials or merge protections; CI uses only disposable local test credentials. Dependency resolution remains package-index dependent; no reproducible-build claim.

## Human approval gate
Status: pending maintainer review, source build + actual Core CI, and stable release promotion before Marketplace listing.
