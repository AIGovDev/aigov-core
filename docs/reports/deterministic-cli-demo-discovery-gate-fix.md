# Deterministic CLI demo discovery-gate fix

Date: 2026-11-30
Scope: `aigov run demo` and `aigov run demo-deterministic` evidence sequences.

## Finding

The default Core projection requires an `ai_discovery_reported` event for every run. Both CLI lifecycle demos omitted that event. A live local run of `aigov run demo-deterministic` therefore reported `BLOCKED` after submitting its final evidence, with `ai_discovery_completed` still missing.

## Change

Both demo sequences now include an `ai_discovery_reported` evidence fixture. Its payload names the source as `aigov_cli_demo_fixture`, sets `scan_performed` to `false`, and explains that no host discovery scan is performed. The quickstart now states that the command demonstrates the evidence lifecycle and verdict projection; it is not a model run, discovery scan, or agent-action enforcement example.

## Validation

- `python -m pytest python/tests/test_demo_deterministic.py -q`: 4 passed.
- `ruff check python/tests/test_demo_deterministic.py`: passed.
- Live local Core smoke, using a local filesystem ledger and a development API key: `aigov run demo-deterministic` produced `BLOCKED` with missing `ai_discovery_completed`, then `VALID` after completing the synthetic evidence sequence, and exported the run JSON.
- Live local Core smoke, using a local filesystem ledger and a development API key: `aigov run demo` returned `VALID` after submitting its complete synthetic evidence sequence.
- The live smoke used the actual Rust runtime and Python CLI. It did not use PostgreSQL, a remote model, or a real discovery scan.

## Limitations

The command is a deterministic lifecycle quickstart only. The separately documented smolagents trusted-execution integration governs registered tool calls through Core and an executor; this change does not alter that authorization path.

## Evaluation gate

**Result: passed in local targeted verification; final CI remains required.** The CLI unit tests passed, and both demo commands were run against the actual local Rust runtime with a filesystem ledger. The runtime returned `VALID` after the synthetic fixture was included. This demonstrates evidence-lifecycle behavior only.

## Human approval gate

This change is submitted as an open pull request for maintainer review. It has not been merged or deployed. It does not execute external agent actions or perform a host discovery scan. A maintainer must review and approve before merging.
