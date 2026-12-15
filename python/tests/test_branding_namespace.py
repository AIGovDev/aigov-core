from __future__ import annotations

from pathlib import Path


def test_repository_contains_no_retired_brand_token() -> None:
    root = Path(__file__).resolve().parents[2]
    forbidden = bytes.fromhex("676f766169")
    excluded = {".git", "target", ".venv", "venv", "__pycache__"}

    violations: list[str] = []
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if any(part in excluded or part.startswith("target") for part in relative.parts):
            continue
        if forbidden in str(relative).lower().encode("utf-8"):
            violations.append(f"path:{relative}")
        if path.is_file():
            try:
                content = path.read_bytes()
            except OSError:
                continue
            if forbidden in content.lower():
                violations.append(f"content:{relative}")

    assert not violations, "retired brand token remains: " + ", ".join(violations)
