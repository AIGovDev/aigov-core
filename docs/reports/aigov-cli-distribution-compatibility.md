# AIGov CLI distribution compatibility

Date: 2026-11-30
Scope: retain the pre-rename console command while making `aigov` primary in future Python builds.

## Finding

A clean virtual environment installed the public `aigov-py==0.2.1` wheel. That published wheel exposes `govai`, while the repository's current `python/pyproject.toml` exposes `aigov`. The current PyPI build therefore does not match the source quickstart command.

## Change

The Python project metadata now keeps `aigov` as the primary command and provides `govai` as a compatibility alias to the exact same entry point. A migration note identifies the already published package mismatch and explains that new source changes become available from PyPI only after a package release. A metadata test guards both entry points.

## Validation

- Clean environment: `pip install aigov-py==0.2.1` succeeded, but `aigov --version` failed because the wheel only installs `govai`; distribution metadata confirmed its existing entry point.
- The new source metadata test is intended to pass after both command names are built into the wheel. CI remains authoritative for the PR.
- No package was uploaded, no release was created, and no existing workflow was changed.

## Limitations

This source change cannot retroactively alter the already published PyPI artifact. The new `aigov` command will be available from PyPI only after an authorized package release containing this commit. No performance, security, or compliance property is claimed.

## Evaluation gate

**Result: finding reproduced in a clean environment; remediation is proposed in source.** The current wheel's installed entry point was inspected directly. The compatibility metadata test must pass in CI before release.

## Human approval gate

This change is an open pull request. It has not been merged or published. A maintainer must review and approve the change, and an authorized release process must publish the next package build.
