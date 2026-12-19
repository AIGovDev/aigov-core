# Python SDK package discovery metadata audit

## Scope

Updates only the package-index introduction and `[project.urls]` in the Python package. Preserves the existing staging developer instructions. The README describes the SDK and CLI as separate from the self-hosted audit service.

## Evaluation gate

Built a local wheel and source distribution for `aigov-py 0.4.0rc1` from staging `6f41f2e3321f98268ca6dc31e92618e1bb38fbb0` with the PR metadata edits applied. Read the wheel `METADATA` and sdist `PKG-INFO`; both declared Markdown and contained the same exact Homepage, Source, Documentation, Issues and Changelog URLs, and the intended README introduction and resource links. A semantic TOML comparison to staging found no change outside the URL table. No release, upload, network service, or production run was performed.

## Human approval gate

Pending maintainer review. Confirm that the package-index description and URLs represent the public SDK and that the metadata change leaves dependency, license, entry-point and build requirements unchanged.
