# Audit report: official MCP Registry listing

This PR adds metadata for the existing local AIGov Core v1 MCP bridge and a manual publication workflow. It changes no runtime behavior, release artifact, or API. The manifest points to pinned v1 installation instructions and declares no hosted endpoints or packages.

## Evaluation gate

- Submitted the exact manifest to the official registry validation endpoint: HTTP 200, `valid: true`, no issues. The registry name lookup found no existing entry at the time of validation.
- Parsed the workflow YAML and checked its shell syntax with `bash -n`. The registry publisher version and archive SHA-256 are pinned. The workflow was not dispatched; OIDC exchange and publication were not tested.

## Risk assessment

Publication writes a public registry entry. The workflow has no automatic trigger and requests OIDC only in its single publishing job. It checks the repository and default staging branch before running, uses read-only repository access, and does not persist checkout credentials.

## Human approval gate

Merge is subject to the repository's normal review and branch protection. After merge, an authorized maintainer must separately dispatch the publishing workflow from staging. This report does not record completed review, approval, or publication.
