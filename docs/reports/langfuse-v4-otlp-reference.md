# Langfuse v4 OTLP reference integration

## Evaluation gate

- Scope: a disposable ticket example, a loopback OTLP smoke test in portable Core CI, and a separately guarded self-hosted Langfuse readback workflow. This PR adds no runtime endpoint, policy rule, executor permission, or deployment.
- [Portable Core CI](https://github.com/AIGovDev/aigov-core/actions/runs/50456696073/job/155686749927) passed the named Langfuse wire smoke step for PR head `4f4eb75af8d6ff451304bb54d775cb39929513ea` before this report-only follow-up. Independent SQLite reads showed one state change followed by a no-op (`true`, `false`); the Core ledger verified in both cases. Local OTLP capture checks the wire contract and matches the exported trace and span identifiers to the linked Core records.
- The [earlier one-shot Langfuse v4.99.0 job](https://github.com/AIGovDev/aigov-core/actions/runs/50021219857/job/154194911756) verified two persisted observations via the Observations v2 API. Both matched the exact trace/span pairs from the Core-verified cases, with no input or output recorded. This run is historical evidence, not a fresh hosted readback on this report commit. The ordinary portable smoke does not launch Langfuse or test its storage.
- Bounds: simulated SQLite effects, loopback endpoints, and disposable data only. Trace/span IDs correlate an observation with evidence; they do not prove an external state change, act as authorization, or publish a ledger pointer back to Langfuse.

## Human approval gate

No human approval is requested or simulated by the fixture. The example's expected `BLOCKED` lifecycle verdict reflects missing promotion approvals; it does not mean Core authorized or blocked the SQLite write. No customer data, production action, or release approval is in scope. Normal maintainer and CI review still apply.
