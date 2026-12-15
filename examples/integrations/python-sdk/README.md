# Python SDK example

Minimal notes for calling the audit API from Python using the **in-repo** client.

## Install (from this repository)

```bash
cd python
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e ".[dev]"
```

## Sample snippet

```python
from aigov.client import AIGovClient
import os

client = AIGovClient(
    os.environ["AIGOV_AUDIT_BASE_URL"],
    api_key=os.environ.get("AIGOV_API_KEY"),
    default_project=os.environ.get("AIGOV_PROJECT"),
)
summary = client.request_json("GET", "/compliance-summary", params={"run_id": os.environ["AIGOV_RUN_ID"]})
print(summary)
```

## Docs

See `docs/integrations/python-sdk.md` and `docs/cli-reference.md`.
