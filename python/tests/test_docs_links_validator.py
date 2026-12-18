"""Tests for local Markdown link validation."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "docs_links", ROOT / "scripts/validate_docs_links.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_local_links_and_fenced_examples(tmp_path):
    (tmp_path / "ok.md").write_text("ok")
    source = tmp_path / "source.md"
    source.write_text(
        "[ok](ok.md#section)\n[remote](https://example.com)\n```\n[example](missing.md)\n```\n"
    )
    assert module.check_markdown(source, tmp_path) == []


def test_missing_and_outside_links_are_reported(tmp_path):
    source = tmp_path / "source.md"
    source.write_text("[missing](missing.md)\n[outside](../outside.md)\n")
    errors = module.check_markdown(source, tmp_path)
    assert len(errors) == 2
    assert "missing:" in errors[0]
    assert "outside repository:" in errors[1]
