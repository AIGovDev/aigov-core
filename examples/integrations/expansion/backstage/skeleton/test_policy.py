"""Install PyYAML, then run this smoke test from the generated repository."""
from pathlib import Path

import yaml


def main():
    policy = yaml.safe_load(Path("aigov.tool-policy.yaml").read_text())
    for tool in policy["tools"]:
        if tool["effect"] == "write" and not tool.get("owner", "").strip():
            raise SystemExit(f"write tool has no owner: {tool['name']}")
    print("All starter write tools have an owner")


if __name__ == "__main__":
    main()
