#!/usr/bin/env python3
"""Write the per-run API key map and principal map for the kind jobs. Used by .github/workflows/helm-kind.yml and the aigov-ci portable install.

The keys are random and exist only on the runner, for the lifetime of one kind cluster. Nothing here is a production credential.
Usage: write_ci_values.py <output-dir> <agent-key> <approver-key> <executor-key>
"""

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    out, agent, approver, executor = Path(argv[0]), argv[1], argv[2], argv[3]
    tenant = "ci-tenant"
    keys = {agent: tenant, approver: tenant, executor: tenant}
    principals = {
        agent: {"principal": "agent:ci", "identity": "agent:ci", "role": "agent", "tenant": tenant},
        approver: {"principal": "approver:ci", "identity": "approver:ci", "role": "approver", "tenant": tenant},
        executor: {"principal": "executor:ci", "identity": "executor:ci", "role": "executor", "tenant": tenant},
    }
    (out / "api-keys.json").write_text(json.dumps(keys), encoding="utf-8")
    (out / "principals.json").write_text(json.dumps(principals), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
