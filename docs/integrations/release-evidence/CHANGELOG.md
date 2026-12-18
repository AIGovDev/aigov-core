# Integration changelog

Changes here affect how integrators collect, retain or inspect evidence.
Each entry names the branch or release that actually contains the change.

## 2026-12-18 · smolagents SQLite checkpoints on staging

The synthetic smolagents demo now accepts `--keep-evidence`. Its standard run
keeps the previous behavior. With the opt-in flag and a fresh output directory,
a consumer can read four local SQLite snapshots instead of relying solely on
incremental console output. The sequence shows initial, denied, approved and
approved no-op states.

- Inspect the [staging change](https://github.com/AIGovDev/aigov-core/pull/610).
- Read the [inspector guidance](https://github.com/AIGovDev/aigov-core/pull/609).
- Expected writes across the three actions: `0 / 1 / 0`.
- Scope: synthetic artifacts on staging, not proof of production execution or
  an external integration release.

[RSS source](releases.xml) · [Integration guides](README.md)
