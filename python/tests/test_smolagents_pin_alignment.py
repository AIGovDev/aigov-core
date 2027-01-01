"""Operational smolagents pins must match the agent-reference extra.

The ``agent-reference`` extra in ``python/pyproject.toml`` is the canonical pin.
A workflow or current install instruction that names a different version makes
CI validate a different adapter version than the one the package declares.
Historical reports keep the version they actually observed and are not rewritten.
"""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_RE = re.compile(r"smolagents==([0-9][0-9A-Za-z.\-]*)")

OPERATIONAL_FILES = (
    ".github/workflows/agent-reference.yml",
    ".github/workflows/release-validation.yml",
    "README.md",
    "docs/articles/integrating-governance-into-agent-frameworks.md",
    "docs/audit/independent-audit-package.md",
)

HISTORICAL_FILES = (
    "docs/reports/smolagents-trusted-adapter.md",
    "docs/security/crypto-agility-and-pqc-plan.md",
    "examples/integrations/huggingface/README.md",
)


def declared_pin() -> str:
    data = tomllib.loads(
        (ROOT / "python" / "pyproject.toml").read_text(encoding="utf-8")
    )
    extra = data["project"]["optional-dependencies"]["agent-reference"]
    pins = [PIN_RE.search(item).group(1) for item in extra if PIN_RE.search(item)]
    assert len(pins) == 1, extra
    return pins[0]


def pins_in(relative_path: str) -> list[str]:
    text = (ROOT / relative_path).read_text(encoding="utf-8")
    return PIN_RE.findall(text)


def mismatches(text: str, canonical: str) -> list[str]:
    return sorted({version for version in PIN_RE.findall(text) if version != canonical})


def test_every_operational_pin_matches_the_agent_reference_extra():
    canonical = declared_pin()
    found = {path: pins_in(path) for path in OPERATIONAL_FILES}
    missing = [path for path, pins in found.items() if not pins]
    assert not missing, f"expected a smolagents pin in each operational file: {missing}"
    wrong = {
        path: pins
        for path, pins in found.items()
        if any(pin != canonical for pin in pins)
    }
    assert not wrong, f"canonical pin is {canonical}; mismatched pins: {wrong}"


def test_historical_reports_keep_the_version_they_observed():
    for path in HISTORICAL_FILES:
        pins = pins_in(path)
        assert pins, f"expected a recorded smolagents version in {path}"
        if path == "examples/integrations/huggingface/README.md":
            # The reproduction note records the extra pin (1.26.1) and the
            # workflow pin (1.26.0) it observed at e13fb53.
            assert "1.26.0" in pins and "1.26.1" in pins, path
        else:
            assert all(pin == "1.26.0" for pin in pins), path


def test_a_mismatched_pin_is_detected():
    canonical = declared_pin()
    assert (
        mismatches(f'python -m pip install "smolagents=={canonical}"', canonical) == []
    )
    other = "1.26.1" if canonical != "1.26.1" else "1.26.0"
    assert mismatches(f"python -m pip install smolagents=={other}", canonical) == [
        other
    ]
