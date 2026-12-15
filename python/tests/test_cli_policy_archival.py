"""`aigov policy verify-bundle --archival`: per-record report through the real CLI entry point.

The archival report never decides time. Missing TSA inputs stay unverified. A tampered or unknown-key signature fails.
"""

import base64
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from aigov_py.policy_bundle_signing import (
    key_id_for_public_key,
    load_trust_from_env_json,
    sign_policy_bundle_ed25519,
)
from nacl.signing import SigningKey

PYTHON_DIR = Path(__file__).resolve().parents[1]
SEED = bytes(range(9, 41))
SK = SigningKey(SEED)
PK_B64 = base64.b64encode(bytes(SK.verify_key)).decode("ascii")
KID = key_id_for_public_key(bytes(SK.verify_key))
ISSUER = "acme-cli-archival"


def _ts(days_from_now: float = 0.0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days_from_now)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trust_json(*, revoked: bool = False, include_key: bool = True) -> str:
    entry = {"issuer_id": ISSUER, "pubkeys_base64": [PK_B64] if include_key else []}
    if revoked:
        entry["revoked_keys"] = [{"kid": KID, "revoked_at_utc": _ts(-1)}]
    return json.dumps([entry])


def _signed_bundle(tmp_path: Path) -> Path:
    src = tmp_path / "policy.json"
    src.write_text(json.dumps({"schema": "aigov.policy.v1", "issuer": {"issuer_id": ISSUER}, "rules": []}))
    out = tmp_path / "signed.json"
    sign_policy_bundle_ed25519(
        src,
        out_path=out,
        issuer_id=ISSUER,
        signer="ci",
        private_key_base64=base64.b64encode(SEED).decode("ascii"),
        created_at_utc=_ts(0),
        trust=load_trust_from_env_json(_trust_json()),
    )
    return out


def _run(args, *, trust_json: str, timeout: int = 120):
    env = {**os.environ, "AIGOV_POLICY_TRUST_ED25519_JSON": trust_json, "PYTHONPATH": str(PYTHON_DIR)}
    return subprocess.run(
        [sys.executable, "-c", "import sys; from aigov_py.cli import main; sys.exit(main(sys.argv[1:]))", *args],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_live_verify_still_prints_ok(tmp_path):
    bundle = _signed_bundle(tmp_path)
    proc = _run(["policy", "verify-bundle", "--path", str(bundle)], trust_json=_trust_json())
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"


def test_archival_reports_each_record_without_timestamp_as_unverified_time(tmp_path):
    bundle = _signed_bundle(tmp_path)
    proc = _run(["policy", "verify-bundle", "--path", str(bundle), "--archival"], trust_json=_trust_json())
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)["records"]
    assert len(report) == 1
    rec = report[0]
    assert rec["signature_valid"] is True
    assert rec["kid"] == KID
    assert rec["status"] == "signature_valid_time_unverified"
    assert rec["verified_signing_time_utc"] is None


def test_archival_tampered_bundle_is_invalid_and_fails(tmp_path):
    bundle = _signed_bundle(tmp_path)
    doc = json.loads(bundle.read_text(encoding="utf-8"))
    doc["rules"] = [{"id": "tampered"}]
    bundle.write_text(json.dumps(doc))
    proc = _run(["policy", "verify-bundle", "--path", str(bundle), "--archival"], trust_json=_trust_json())
    assert proc.returncode != 0
    rec = json.loads(proc.stdout)["records"][0]
    assert rec["signature_valid"] is False
    assert rec["status"] == "invalid"


def test_archival_unknown_key_fails(tmp_path):
    bundle = _signed_bundle(tmp_path)
    proc = _run(
        ["policy", "verify-bundle", "--path", str(bundle), "--archival"],
        trust_json=_trust_json(include_key=False),
    )
    assert proc.returncode != 0


def test_archival_revoked_key_is_reported_not_decided(tmp_path):
    bundle = _signed_bundle(tmp_path)
    proc = _run(
        ["policy", "verify-bundle", "--path", str(bundle), "--archival"],
        trust_json=_trust_json(revoked=True),
    )
    rec = json.loads(proc.stdout)["records"][0]
    assert rec["signature_valid"] is True
    assert rec["key_revoked"] is True
    assert rec["status"] == "key_revoked_time_unverified"


def test_archival_crl_without_ca_does_not_claim_a_verified_time(tmp_path):
    bundle = _signed_bundle(tmp_path)
    crl = tmp_path / "missing.crl.pem"
    proc = _run(
        ["policy", "verify-bundle", "--path", str(bundle), "--archival", "--timestamp-crl", str(crl)],
        trust_json=_trust_json(),
    )
    assert proc.returncode == 0, proc.stderr
    rec = json.loads(proc.stdout)["records"][0]
    assert rec["verified_signing_time_utc"] is None
    assert rec["status"] == "signature_valid_time_unverified"


def test_archival_is_not_available_without_trust(tmp_path):
    bundle = _signed_bundle(tmp_path)
    proc = _run(["policy", "verify-bundle", "--path", str(bundle), "--archival"], trust_json="")
    assert proc.returncode != 0
    assert "AIGOV_POLICY_TRUST_ED25519_JSON" in proc.stderr


@pytest.mark.parametrize("flag", ["--timestamp-ca-file", "--timestamp-untrusted-file", "--timestamp-policy-oid"])
def test_timestamp_options_take_explicit_values_only(flag, tmp_path):
    """The options exist and take a value; the CLI never supplies a default CA, intermediate, or policy OID."""
    bundle = _signed_bundle(tmp_path)
    proc = _run(["policy", "verify-bundle", "--path", str(bundle), "--archival", flag, "x"], trust_json=_trust_json())
    assert proc.returncode == 0, proc.stderr

@pytest.mark.parametrize("flag", ["--timestamp-ca-file", "--timestamp-untrusted-file", "--timestamp-policy-oid", "--timestamp-crl"])
def test_timestamp_options_without_archival_fail_closed(flag, tmp_path):
    """A live check must never silently discard operator-supplied timestamp inputs."""
    bundle = _signed_bundle(tmp_path)
    proc = _run(["policy", "verify-bundle", "--path", str(bundle), flag, "x"], trust_json=_trust_json())
    assert proc.returncode != 0
    assert "--timestamp-* options require --archival" in proc.stderr
    assert proc.stdout.strip() == ""
