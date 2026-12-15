"""Hybrid export signatures, including both directions of Rust/Python interop."""

import copy
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from aigov_py.hybrid_export import public_keys, sign_hybrid_export, verify_hybrid_export

ROOT = Path(__file__).resolve().parents[2]
EXPORT = ROOT / "contracts/fixtures/interop/rust-signed-export-v3.json"
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
CREATED = "2029-12-31T00:00:00Z"


def setup_record():
    ed, ml = bytes(range(32)), bytes(reversed(range(32)))
    ed_pub, ml_pub = public_keys(ed, ml)
    trust = {
        "issuer_id": "test-issuer",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "active_from_utc": "2020-01-01T00:00:00Z",
        "active_until_utc": None,
        "revoked": False,
    }
    export = json.loads(EXPORT.read_text())
    return export, trust, ed, ml


def test_both_signatures_and_metadata_are_required():
    export, trust, ed, ml = setup_record()
    sig = sign_hybrid_export(export, trust, "signer", CREATED, None, ed, ml, NOW)
    verify_hybrid_export(export, sig, trust, NOW)
    for field in (
        "ed25519_signature_base64",
        "ml_dsa_65_signature_base64",
        "signer",
        "issuer_id",
        "document_sha256",
        "ed25519_kid",
        "ml_dsa_65_kid",
        "schema",
    ):
        changed = dict(sig)
        changed[field] = "invalid"
        with pytest.raises(ValueError):
            verify_hybrid_export(export, changed, trust, NOW)
    changed = copy.deepcopy(export)
    changed["environment"] = "tampered"
    with pytest.raises(ValueError):
        verify_hybrid_export(changed, sig, trust, NOW)
    for field in ("ed25519_signature_base64", "ml_dsa_65_signature_base64"):
        changed_sig = dict(sig)
        del changed_sig[field]
        with pytest.raises(ValueError):
            verify_hybrid_export(export, changed_sig, trust, NOW)


def test_trust_windows_revocation_and_expiry():
    export, trust, ed, ml = setup_record()
    sig = sign_hybrid_export(
        export, trust, "signer", CREATED, "2031-01-01T00:00:00Z", ed, ml, NOW
    )
    for changed in (
        dict(trust, revoked=True),
        dict(trust, active_from_utc="2031-01-01T00:00:00Z"),
        dict(trust, active_until_utc="2030-01-01T00:00:00Z"),
        dict(trust, issuer_id="other"),
    ):
        with pytest.raises(ValueError):
            verify_hybrid_export(export, sig, changed, NOW)
    with pytest.raises(ValueError):
        verify_hybrid_export(
            export, sig, trust, datetime(2031, 1, 1, tzinfo=timezone.utc)
        )
    with pytest.raises(ValueError):
        sign_hybrid_export(export, trust, "signer", CREATED, None, ed, bytes(32), NOW)


def test_rust_python_interop(tmp_path):
    binary = os.environ.get("AIGOV_HYBRID_RUST_BIN")
    if not binary:
        pytest.skip("set AIGOV_HYBRID_RUST_BIN to run Rust interoperability")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ed, ml, trust = (tmp_path / name for name in ("ed.seed", "ml.seed", "trust.json"))
    subprocess.run(
        [binary, "keygen", "interop", "2020-01-01T00:00:00Z", ed, ml, trust], check=True
    )
    rust_sig = tmp_path / "rust.json"
    subprocess.run(
        [binary, "sign", EXPORT, trust, "signer", now, "-", ed, ml, rust_sig],
        check=True,
    )
    doc = json.loads(EXPORT.read_text())
    config = json.loads(trust.read_text())
    verify_hybrid_export(
        doc, json.loads(rust_sig.read_text()), config, datetime.now(timezone.utc)
    )
    python_sig = sign_hybrid_export(
        doc,
        config,
        "signer",
        now,
        None,
        bytes.fromhex(ed.read_text().strip()),
        bytes.fromhex(ml.read_text().strip()),
        datetime.now(timezone.utc),
    )
    path = tmp_path / "python.json"
    path.write_text(json.dumps(python_sig))
    subprocess.run([binary, "verify", EXPORT, path, trust], check=True)
    python_sig["ml_dsa_65_signature_base64"] = python_sig["ed25519_signature_base64"]
    path.write_text(json.dumps(python_sig))
    assert (
        subprocess.run([binary, "verify", EXPORT, path, trust], check=False).returncode
        != 0
    )
