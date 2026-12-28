# Approval materialization regression audit

## Evaluation gate

Adds Rust approval-binding tests and Python trusted executor tests inspired by the reference vectors shared in Pydantic AI issue 6452. No runtime code, policy, key handling, or deployment behavior changes.

## Checks

- Local Rust approval evidence suite: 20 passed on the development base.
- Local targeted Python executor tests: 5 passed, including three argument mutations, one completed replay and an ambiguous-outcome check.
- PR CI lifecycle suite: 46 passed. The exact-count gate initially expected 43; the expected count is updated to include the three new cases.
- The Python tests use the real trusted executor and a file-backed Core stand-in with a synthetic file effect. The Rust tests compare canonical digests and approval decisions.

## Limits

These tests do not establish end-to-end behavior against a live Core or Pydantic runtime. No external production action was performed. Fresh CI checks are required on the updated PR.

## Human approval gate

The tests exercise signed approval binding and single-use authorization with synthetic arguments and a local effect file. No production action, access grant, or deployment is approved by this report. Maintainer review and CI remain required.
