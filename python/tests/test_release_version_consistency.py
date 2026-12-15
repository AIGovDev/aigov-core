"""The release candidate version is the same in every place that declares it (negative control: a mismatch is reported).

The pinned public PyPI references (the composite action and the installation snippets) name the last published release on purpose
and are not checked here; they change when a release is published.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _toml_version(path: Path) -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    assert m, path
    return m.group(1)


def _pep440(v: str) -> str:
    # 0.4.0-rc.1 and 0.4.0rc1 are the same PEP 440 version
    return re.sub(r"[-_.]?rc[-_.]?", "rc", v)


def _versions() -> dict[str, str]:
    out = {
        "rust/Cargo.toml": _toml_version(ROOT / "rust" / "Cargo.toml"),
        "python/pyproject.toml": _toml_version(ROOT / "python" / "pyproject.toml"),
    }
    lock = (ROOT / "rust" / "Cargo.lock").read_text(encoding="utf-8")
    name = re.search(r'^name = "([^"]+)"', (ROOT / "rust" / "Cargo.toml").read_text(encoding="utf-8"), re.M).group(1)
    m = re.search(r'\[\[package\]\]\nname = "%s"\nversion = "([^"]+)"' % re.escape(name), lock)
    assert m
    out["rust/Cargo.lock (root package)"] = m.group(1)
    cit = re.search(r'^version:\s*"([^"]+)"', (ROOT / "CITATION.cff").read_text(encoding="utf-8"), re.M)
    out["CITATION.cff"] = cit.group(1)
    chart = (ROOT / "deployments" / "helm" / "aigov-core" / "Chart.yaml").read_text(encoding="utf-8")
    out["Helm appVersion"] = re.search(r'^appVersion:\s*"([^"]+)"', chart, re.M).group(1)
    return out


def test_every_declared_version_is_the_same_release_candidate():
    versions = _versions()
    canon = {k: _pep440(v) for k, v in versions.items()}
    assert len(set(canon.values())) == 1, versions


def test_changelog_latest_release_is_the_candidate_version():
    versions = _versions()
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{versions['rust/Cargo.toml']}]" in text


def test_a_mismatch_is_detected():
    # Negative control: the same comparison must reject a different version.
    assert _pep440("0.4.0-rc.1") != _pep440("0.2.1")
    assert _pep440("0.4.0-rc.1") == _pep440("0.4.0rc1")
