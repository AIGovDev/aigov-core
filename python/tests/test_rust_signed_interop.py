"""Cross-language signature interop: a record signed by the Rust signer must verify in Python.

The fixture ``contracts/fixtures/interop/rust-signed-export-v3.json`` was produced by
``rust/src/bin/sign_audit_export_once.rs`` (Ed25519, payload_version 3, alg/kid inside the digest).
Only the public key is committed (``rust-signed-export-v3.trust.json``); the signing seed is not in the repository.

Negative cases check that the Python verifier refuses tampering, forged bytes, a wrong or unknown key,
and an algorithm it does not implement (no silent downgrade or relabelling).
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest

from aigov_py.audit_export_signing import verify_audit_export_ed25519_signature
from aigov_py.policy_bundle_signing import TrustEd25519

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "contracts" / "fixtures" / "interop"
SIGNED = FIXTURES / "rust-signed-export-v3.json"
TRUST_FILE = FIXTURES / "rust-signed-export-v3.trust.json"


def _load() -> tuple[dict, list[TrustEd25519]]:
    doc = json.loads(SIGNED.read_text(encoding="utf-8"))
    raw = json.loads(TRUST_FILE.read_text(encoding="utf-8"))
    trust = [
        TrustEd25519(issuer_id=t["issuer_id"], pubkeys_base64=tuple(t["pubkeys_base64"]))
        for t in raw["trust"]
    ]
    return doc, trust


def test_rust_signed_record_is_v3_ed25519() -> None:
    doc, _ = _load()
    (sig,) = doc["signatures"]
    assert sig["kind"] == "ed25519"
    assert sig["payload_version"] == 3
    assert sig["alg"] == "Ed25519"
    assert len(sig["kid"]) == 64


def test_python_verifies_rust_signature() -> None:
    doc, trust = _load()
    verify_audit_export_ed25519_signature(doc, trust=trust)


def test_tampered_signed_metadata_is_refused() -> None:
    doc, trust = _load()
    for field in ("policy_version", "environment"):
        bad = copy.deepcopy(doc)
        bad[field] = f"{bad[field]}-tampered"
        with pytest.raises(ValueError, match="digest mismatch"):
            verify_audit_export_ed25519_signature(bad, trust=trust)


def test_signer_metadata_swap_is_refused() -> None:
    doc, trust = _load()
    bad = copy.deepcopy(doc)
    bad["signatures"][0]["signer"] = "someone-else"
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_audit_export_ed25519_signature(bad, trust=trust)


def test_forged_signature_bytes_are_refused() -> None:
    doc, trust = _load()
    bad = copy.deepcopy(doc)
    bad["signatures"][0]["signature"]["value"] = base64.b64encode(bytes(64)).decode("ascii")
    with pytest.raises(ValueError, match="forged or corrupt"):
        verify_audit_export_ed25519_signature(bad, trust=trust)


def test_unsupported_algorithm_is_refused_not_downgraded() -> None:
    doc, trust = _load()
    bad = copy.deepcopy(doc)
    bad["signatures"][0]["alg"] = "ML-DSA-65"
    with pytest.raises(ValueError, match="unsupported signature alg"):
        verify_audit_export_ed25519_signature(bad, trust=trust)


def test_wrong_trusted_key_is_refused() -> None:
    doc, _ = _load()
    other = TrustEd25519(
        issuer_id="interop-issuer",
        pubkeys_base64=(base64.b64encode(bytes(range(32))).decode("ascii"),),
    )
    with pytest.raises(ValueError):
        verify_audit_export_ed25519_signature(doc, trust=[other])


def test_unknown_issuer_is_refused() -> None:
    doc, trust = _load()
    other_issuer = [TrustEd25519(issuer_id="someone-else", pubkeys_base64=trust[0].pubkeys_base64)]
    with pytest.raises(ValueError, match="no trusted key"):
        verify_audit_export_ed25519_signature(doc, trust=other_issuer)
