"""Snapshot test for committed signed audit export bundle demo fixture."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
from types import SimpleNamespace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "examples/signed-audit-export-bundle/demo.valid.zip"
TRUST = ROOT / "examples/signed-audit-export-bundle/trust-demo.json"
SNAPSHOT = ROOT / "examples/signed-audit-export-bundle/expected-verification.snapshot.json"
BINARY = ROOT / "rust/target/debug/verify_audit_export_bundle_once"


@pytest.fixture(scope="module")
def verifier_binary() -> Path:
    if not BINARY.is_file():
        subprocess.run(
            ["cargo", "build", "--bin", "verify_audit_export_bundle_once"],
            cwd=ROOT / "rust",
            check=True,
        )
    assert BINARY.is_file(), "verify_audit_export_bundle_once missing after build"
    return BINARY


def _verify(verifier_binary: Path) -> dict:
    env = os.environ.copy()
    env["AIGOV_POLICY_TRUST_ED25519_JSON"] = TRUST.read_text(encoding="utf-8")
    proc = subprocess.run(
        [str(verifier_binary), "--json", str(BUNDLE)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    out = json.loads(proc.stdout)
    assert isinstance(out, dict)
    return out


def test_demo_bundle_verifies_success(verifier_binary: Path) -> None:
    result = _verify(verifier_binary)
    assert result["overall_status"] == "success"
    assert result["signature_verified"] is True
    assert result["canonical_bundle_digest_verified"] is True
    assert result["replay_validation_passed"] is True
    assert result["unsigned_dependency_detected"] is False


def test_demo_bundle_matches_snapshot(verifier_binary: Path) -> None:
    result = _verify(verifier_binary)
    expected = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    for key in expected:
        assert result.get(key) == expected[key], f"mismatch on {key}"


def test_generate_script_roundtrip(tmp_path: Path) -> None:
    out = tmp_path / "demo.zip"
    trust = tmp_path / "trust.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/generate_signed_audit_export_bundle_demo.py"),
            "--out",
            str(out),
            "--trust-out",
            str(trust),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    assert out.is_file()
    assert trust.is_file()


def test_offline_verifier_challenge(verifier_binary: Path, tmp_path: Path) -> None:
    report = tmp_path / "challenge.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "benchmarks/offline-verifier-challenge/run.py"),
            "--binary",
            str(verifier_binary),
            "--output",
            str(report),
        ],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, (proc.stderr, report.read_text() if report.exists() else proc.stdout)
    result = json.loads(report.read_text(encoding="utf-8"))
    assert result["all_expected"] is True
    assert {row["case"]: row["observed"] for row in result["cases"]} == {
        "intact": "accept",
        "wrong_expected_issuer": "reject",
        "changed_export_bytes": "reject",
        "missing_export": "reject",
        "missing_manifest": "reject",
    }
    assert all(row["zip_readable"] for row in result["cases"])
    manifest_case = next(r for r in result["cases"] if r["case"] == "missing_manifest")
    assert manifest_case["overall_status"] == "incomplete_manifest"
    assert {"stage": "manifest", "code": "manifest_missing"} in manifest_case["failure_codes"]
    assert manifest_case["mutation"]["removed"] == "manifest.json"
    assert manifest_case["mutation"]["surviving_bytes_unchanged"] is True


@pytest.mark.parametrize(
    ("status", "observed"),
    [("incomplete_manifest", "reject"), ("hash_mismatch", "error")],
)
def test_missing_manifest_requires_matching_status(
    status: str, observed: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evaluate = runpy.run_path(str(ROOT / "benchmarks/offline-verifier-challenge/run.py"))["evaluate"]
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(b"fixture")
    output = json.dumps({
        "overall_status": status,
        "failures": [{"stage": "manifest", "code": "manifest_missing"}],
    })
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: SimpleNamespace(
        returncode=1, stdout=output
    ))
    result = evaluate(Path("unused"), bundle, "{}", "issuer", False,
                      {"stage": "manifest", "code": "manifest_missing"},
                      expected_status="incomplete_manifest")
    assert result["observed"] == observed
