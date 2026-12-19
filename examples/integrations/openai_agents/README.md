# OpenAI Agents SDK: approval and observed effect

A real SDK Runner pauses a function tool until explicitly approved or denied. A
scripted model emits exactly one synthetic call, so there is no API key or model
service. Tracing is disabled. The tool touches only its own temporary T-17 ticket.
An independent file read before and after the SDK resume verifies the write
counter and resulting state instead of trusting the model or the tool's return.

| Case | Approval | Tool entries | Observed effects | Ticket status |
|---|---|---:|---:|---|
| allowed | allow | 1 | 1 | pending → resolved |
| denied | deny | 0 | 0 | pending → pending |
| allowed_noop | allow | 1 | 0 | resolved → resolved |

Run from the repository root with Python 3.12:

```bash
python -m venv .venv-openai-agents
. .venv-openai-agents/bin/activate
pip install -r examples/integrations/openai_agents/requirements.txt
python examples/integrations/openai_agents/run_demo.py
```

For local export and receipt verification, start a disposable Core runtime using
the [runtime quickstart](../../../docs/quickstart-runtime.md) and export its local
`AIGOV_API_KEY` and `AIGOV_AUDIT_BASE_URL`. Then run:

```bash
python examples/integrations/openai_agents/run_demo.py --verify-ledger
```

This opt-in path only accepts a loopback HTTP runtime. It records the scripted
evaluation observations, reads each event back, checks the ingest receipt
against the exported hash chain, and checks runtime verification. An accepted
ledger record preserves the submitted observation; it is not independent proof
of that observation. The SDK owns the approval pause and decision, not AIGov.
This is one local function-tool path, not a test of hosted tools, live models,
external side effects, or the full governance lifecycle.
