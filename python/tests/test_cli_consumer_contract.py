"""Cross-repository contract for the command-line surface that Compliance Engine depends on.

Compliance Engine runs this CLI as a separate process (`aigov policy verify-bundle`, `aigov --version`).
It relies on: the version series, exit status 0 with stdout `ok` for an accepted bundle, a non-zero
exit status for a refused bundle, and the trust configuration read from AIGOV_POLICY_TRUST_ED25519_JSON.
The shared vectors in contracts/policy-signing/vectors.json define the expected outcomes.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "contracts" / "policy-signing" / "vectors.json").read_text(encoding="utf-8"))["vectors"]


def _cli(*args, env=None):
    return subprocess.run(
        [sys.executable, "-m", "aigov_py.cli", *args],
        capture_output=True, text=True, timeout=120, check=False, env=env or dict(os.environ),
    )


def test_version_is_the_0_4_series():
    out = _cli("--version")
    assert out.returncode == 0, out.stderr
    assert re.match(r"^\s*0\.4\.", out.stdout), out.stdout


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_verify_bundle_exit_contract(tmp_path, vector):
    doc = tmp_path / "policy.json"
    doc.write_text(json.dumps(vector["policy"]), encoding="utf-8")
    env = dict(os.environ)
    env["AIGOV_POLICY_TRUST_ED25519_JSON"] = json.dumps(vector["trust"])
    out = _cli("policy", "verify-bundle", "--path", str(doc), env=env)
    if vector["core_outcome"] == "accept":
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip() == "ok"
    else:
        assert out.returncode != 0, out.stdout
        assert out.stdout.strip() != "ok"


def test_sign_bundle_reads_key_from_file_not_argv(tmp_path):
    from nacl.signing import SigningKey
    import base64

    seed = b"\x51" * 32
    key_file = tmp_path / "key.b64"
    key_file.write_text(base64.b64encode(seed).decode("ascii") + "\n", encoding="utf-8")
    key_file.chmod(0o600)
    src = tmp_path / "policy.json"
    src.write_text(json.dumps(VECTORS[0]["policy"] | {"signatures": []}), encoding="utf-8")
    out_path = tmp_path / "signed.json"
    out = _cli(
        "policy", "sign-bundle", "--in", str(src), "--out", str(out_path), "--issuer-id", "issuer1",
        "--signer", "contract", "--private-key-file", str(key_file), "--created-at-utc", "2026-01-01T00:00:00Z",
    )
    assert out.returncode == 0, out.stderr
    pk = base64.b64encode(SigningKey(seed).verify_key.encode()).decode("ascii")
    env = dict(os.environ)
    env["AIGOV_POLICY_TRUST_ED25519_JSON"] = json.dumps([{"issuer_id": "issuer1", "pubkeys_base64": [pk]}])
    verify = _cli("policy", "verify-bundle", "--path", str(out_path), env=env)
    assert verify.returncode == 0, verify.stderr
    assert verify.stdout.strip() == "ok"
