---
title: "AIGov Core: What does this evidence prove?"
lang: en
---

**Permission is all you need.**

AIGov Core records and verifies policy evidence; execution authorization requires an enforcement point on the path to the side effect.

This index points to the documentation from the same commit used to build this page. Start with the record you have and the question you need to answer.

| If you need to know… | Start here |
| --- | --- |
| What the local runtime accepts, records, and returns | [Runtime quickstart](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/docs/quickstart-runtime.md) |
| What `VALID`, `INVALID`, and `BLOCKED` mean on the mounted API | [Runtime API contract](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/docs/runtime-api-contract.md) |
| What the offline verifier checks about an exported bundle | [Signed audit export verifier](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/docs/signed-audit-export-verifier.md) |
| What public test results support (and what they do not) | [Test scope and limits](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/docs/test-scope.md) |
| How to reproduce a synthetic evidence verification run independently | [Independent replication](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/docs/research/independent-replication.md) |

## A useful boundary

A governance verdict describes the evidence recorded for a run under the configured policy. Read the API contract for its exact interpretation. A verified export is not, on its own, a measurement of a change in an external system. If the question is what state changed, identify a separate observation of the target state.

[Repository scope](https://github.com/AIGovDev/aigov-core/blob/@COMMIT@/OPEN_SOURCE_SCOPE.md) · [Browse this exact revision](https://github.com/AIGovDev/aigov-core/tree/@COMMIT@)
