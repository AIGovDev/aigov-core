"""Shared audit export v3 digest vector (fixture also checked by rust/tests/audit_export_v3_shared_vector.rs)."""

import json
from pathlib import Path

import pytest
from aigov_py.audit_export_signing import (
    audit_export_signing_digest_v3,
    canonical_audit_export_signing_payload,
    document_digest_sha256,
)
from aigov_py.policy_bundle_signing import key_id_for_public_key

FIXTURE = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "audit-export-v3-digest-vectors.json"
DOC = json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", DOC["vectors"], ids=lambda v: v["name"])
def test_export_v3_digest_matches_shared_vector(vector):
    inp, exp = vector["input"], vector["expected"]
    kid = key_id_for_public_key(bytes.fromhex(inp["public_key_hex"]))
    assert kid == exp["kid"]
    doc = inp["export"]
    assert canonical_audit_export_signing_payload(doc).as_dict() == exp["payload"]
    assert document_digest_sha256(doc) == exp["document_sha256"]
    digest = audit_export_signing_digest_v3(
        doc,
        issuer_id=inp["issuer_id"],
        signer=inp["signer"],
        created_at_utc=inp["created_at_utc"],
        expires_at_utc=inp["expires_at_utc"],
        alg=inp["alg"],
        kid=kid,
    )
    assert digest == exp["digest_sha256"]
