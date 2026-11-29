# AIGov Core namespace migration report

**Date:** 2026-11-29  
**Scope:** Repository-wide replacement of retired product, API, environment, schema, module, and file identifiers with canonical AIGov Core names.

## Change

- Removed compatibility aliases for the retired CLI, environment variables, request headers, schema identifiers, backend names, and module paths.
- Updated implementation, tests, generated fixtures, examples, and historical report wording to use the canonical namespace.
- Replaced five outdated Cursor Marketplace captures with fresh captures of real CLI and repository-rule output. The captures are terminal screenshots, not Cursor application UI.

## Validation

- `make cursor-plugin-check` — pass, including MCP handshake, gate pass, valid evidence-pack verification, and audit-template dry-run.
- `make cursor-marketplace-listing-check` — pass.
- `python3 -m pytest python/tests/test_cursor_marketplace_publication.py python/tests/test_branding_namespace.py -q` — 8 passed.
- `python3 scripts/validate_changelog.py` — pass.
- Repository text and tracked paths contain no retired namespace token; OCR over the five new screenshots found no old product name.

The namespace changes are intentionally breaking and require a coordinated release. These are internal checks; this report does not claim independent security review, Marketplace approval, factual truth of evidence, signer identity, action occurrence, or regulatory compliance.

## Evaluation gate

The migration is validated by repository tests and CI; this gate evaluates naming and interface consistency only. It does not establish factual truth, signer identity, action occurrence, or regulatory compliance. The five Marketplace assets are terminal captures of real command/rules output, not screenshots of the Cursor application.

## Human approval gate

This is an intentionally breaking change. Maintainer review and release scheduling are required before adoption. Cursor Marketplace legal/marketing review, portal submission, and approval remain pending; no external approval is claimed.
