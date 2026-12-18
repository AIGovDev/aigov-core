# Temporal approval revalidation reference

## Evaluation gate

- Scope: local reference integration plus one CI step in the existing release-Core customer-pilot job. The change adds no runtime endpoints, policy rules, executor privileges, production credentials, or deployment changes.
- Local check: the real sandboxed Temporal development server exercised Worker shutdown, an offline signal, and replacement. The Core test double returned one synthetic effect for the still-approved action and none after revocation. Ruff, formatting, and CLI help passed for the example. Six additional local checks exercised the revised request guard, including rejected requests, missing ledger fields, and unexpected authorization.
- Live check: [agent-reference / customer-pilot-end-to-end](https://github.com/AIGovDev/aigov-core/actions/runs/50002447783/job/154133424657) passed the named Temporal step on commit `63dbddb0ecd2e27e4161a12677150c5bd3f668b7` using release Core with a fresh PostgreSQL database. The sample requires a recorded approval request with no execution authorization and runs the same entry point in CI. It verifies one synthetic effect with a recorded receipt if approval remains current, and `DENY` with `approval_revoked`, no effect, and no receipt if revoked. Both paths check Core evidence. The report-only follow-up is subject to fresh checks.
- Bounds: simulated approver and local synthetic callback only. Worker replacement is graceful while the orchestrator and Core remain live. This is not a test of hard crashes, retry after a side effect, real ticket systems, atomic revocation with external systems, or exactly-once external execution.

## Human approval gate

The fixture models the approval and revocation as a separate Core identity. The Activity revalidates the original approval before attempting the trusted synthetic callback. No customer data, real writes, external publication, or production release was authorized. Normal maintainer and CI review still apply.
