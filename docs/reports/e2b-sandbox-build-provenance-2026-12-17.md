# E2B sandbox build provenance probe

## Scope

This change adds an opt-in staging probe at `scripts/staging/e2b_build_provenance_check.py`. It compares the `sandboxBuildId` in an E2B `sandbox.lifecycle.created` event with the immutable build ID already recorded by the AIGov approval flow. It does not change AIGov runtime policy or enforcement.

## Evaluation gate

- The probe performs an authenticated HTTP `GET` only against E2B's lifecycle Events API. It does not create, resume, update, pause, or terminate a sandbox.
- It filters by the requested sandbox ID and creation-event type. If there are multiple candidate events, the caller must provide the exact sandbox execution ID. Missing event/build evidence or a build mismatch fails closed.
- The API key is read from an environment variable and is never printed. JSON evidence includes the event ID, event timestamp, sandbox/build IDs and comparison result.
- **Offline tests:** 8/8 passed locally. Coverage includes matching and mismatching IDs, missing/ambiguous events, sandbox/execution selection, and asserting the API request is an authenticated GET. The same test file is added to the AIGov CI workflow.
- **Live staging check:** not run. This environment has no E2B API key, target sandbox ID, or approved build ID. No E2B API request was made.

## Limitations

The creation event establishes which build E2B recorded when that sandbox execution started. It does not prove the sandbox's later in-memory state, attest files after startup, or itself enforce a deployment gate. The approved build ID must come from the authoritative AIGov approval evidence. E2B documents a default seven-day event-retention window, so the check must run within that window.

## Human approval gate

No live sandbox was contacted or changed, no deployment was performed, and no credentials were added to the repository. Human review and merge authorization remain pending.
