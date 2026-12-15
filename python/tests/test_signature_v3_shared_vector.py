"""Shared v3 digest vector: the same fixture is checked by the Rust integration test."""

import json
from pathlib import Path

import pytest
from aigov_py.canonical_json import canonical_bytes
from aigov_py.policy_bundle_signing import (
    key_id_for_public_key,
    policy_signature_digest_v3,
    require_canonical_timestamp,
)

FIXTURE = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "signature-v3-digest-vectors.json"
DOC = json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", DOC["vectors"], ids=lambda v: v["name"])
def test_v3_digest_matches_shared_vector(vector):
    inp = vector["input"]
    pk = bytes.fromhex(inp["public_key_hex"])
    kid = key_id_for_public_key(pk)
    assert kid == vector["expected"]["kid"]

    fields = {
        "payload_version": 3,
        "alg": inp["alg"],
        "kid": kid,
        "policy_digest_sha256": inp["policy_digest_sha256"],
        "issuer_id": inp["issuer_id"],
        "signer": inp["signer"],
        "created_at_utc": inp["created_at_utc"],
        "expires_at_utc": inp["expires_at_utc"],
    }
    assert canonical_bytes(fields).decode("utf-8") == vector["expected"]["canonical_payload"]

    digest = policy_signature_digest_v3(
        policy_digest_sha256=inp["policy_digest_sha256"],
        issuer_id=inp["issuer_id"],
        signer=inp["signer"],
        created_at_utc=inp["created_at_utc"],
        expires_at_utc=inp["expires_at_utc"],
        alg=inp["alg"],
        kid=kid,
    )
    assert digest == vector["expected"]["digest_sha256"]


@pytest.mark.parametrize("raw", DOC["rejected_timestamps"])
def test_non_canonical_timestamps_are_rejected(raw):
    with pytest.raises(ValueError):
        require_canonical_timestamp(raw, "created_at_utc")


def test_canonical_timestamp_is_accepted():
    assert require_canonical_timestamp("2026-01-01T00:00:00Z", "created_at_utc") == "2026-01-01T00:00:00Z"
