# Python SDK distribution license audit

## Scope

This changes distribution contents only. `python/LICENSE` is the byte-identical repository-root license, and `python/pyproject.toml` explicitly includes it. The existing `AGPL-3.0-only` license expression, SDK version, dependency declarations, and `aigov` console entry point are unchanged.

## Evaluation gate

Locally evaluated on staging source revision `531dadbd400192ce9a0a17fb8922954c0e88af38` using setuptools 84.2.1. The baseline wheel and source distribution built successfully but lacked the license file. With the patch, both rebuilt artifacts and an independently rebuilt wheel from the source distribution contained the unchanged license bytes and `License-File: LICENSE`; the original expression and entry point were preserved. The check did not run native Nixpkgs or FreeBSD builds. No release or upload was performed.

## Human approval gate

Pending maintainer review. Confirm the two license copies are byte-identical and that the patch is confined to packaging metadata, the license file, and this report. Revert the packaging changes to restore the prior distribution contents.
