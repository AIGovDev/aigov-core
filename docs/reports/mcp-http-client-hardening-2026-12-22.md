# Local MCP and HTTP client behavior (2026-12-22)

## Scope

PR #677 targets staging at `51c0483`. It refines the local MCP bridge and built-in Python HTTP client boundaries, retains the separate local developer CLI, adds regression tests, and includes the runtime client tests in the existing Python smoke workflow. No Rust service, deployment, dependency, license, or branch-protection change is included.

## Evaluation gate

Status: passed for the local checks below; repository CI on the current PR head remains the merge authority.

- Combined Python regression suite with frozen dependencies: 239 passed.
- Python smoke lint and formatting checks, replay viewer hash-chain test, and diff whitespace check: passed.
- All ten implementation, documentation, test, and workflow files on PR head `f16ada7` matched the locally tested tree byte-for-byte before this report was added.
- Regression checks used local fixtures, simulated credentials, and loopback HTTP. They do not establish an OS sandbox, general security certification, production behavior, or a guarantee for caller-supplied transports.
- The independent GitHub Python smoke workflow on `f16ada7` passed. The report gate required this report; full CI on the updated head is pending.

## Human approval gate

Status: pending maintainer review and successful required CI.

Reviewer: pending.
