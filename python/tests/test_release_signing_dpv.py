"""Release signing and provenance verification with ephemeral test keys. No production key is created or used."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

from nacl.signing import SigningKey

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_signing", REPO / "scripts" / "release" / "release_signing.py")
rs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rs)


@pytest.fixture()
def release(tmp_path):
    key = SigningKey.generate()
    key_file = tmp_path / "test-signing-key.b64"
    key_file.write_text(base64.b64encode(bytes(key)).decode())
    pub_file = tmp_path / "test-signing-pub.b64"
    pub_file.write_text(base64.b64encode(bytes(key.verify_key)).decode())
    out = tmp_path / "release"
    out.mkdir()
    (out / "aigov_audit").write_bytes(b"binary bytes")
    (out / "aigov_py-0.2.1-py3-none-any.whl").write_bytes(b"wheel bytes")
    rs.sign(out, key_file, "0" * 40)
    return out, pub_file, key_file


def test_a_signed_release_verifies(release):
    out, pub, _ = release
    assert rs.verify(out, pub) == []


def test_a_changed_artifact_is_detected(release):
    out, pub, _ = release
    (out / "aigov_audit").write_bytes(b"tampered")
    assert any("changed after signing: aigov_audit" in e for e in rs.verify(out, pub))


def test_a_different_signer_is_rejected(release, tmp_path):
    out, _, _ = release
    other = SigningKey.generate()
    other_pub = tmp_path / "other.b64"
    other_pub.write_text(base64.b64encode(bytes(other.verify_key)).decode())
    errors = rs.verify(out, other_pub)
    assert any("does not verify" in e for e in errors)


def test_a_forged_sums_file_is_rejected(release):
    out, pub, _ = release
    sums = (out / "SHA256SUMS").read_text().replace("aigov_audit", "aigov_audit_evil")
    (out / "SHA256SUMS").write_text(sums)
    assert any("does not verify" in e for e in rs.verify(out, pub))


def test_an_unlisted_artifact_is_rejected(release):
    out, pub, _ = release
    (out / "extra.tar.gz").write_bytes(b"not covered")
    assert any("not covered by SHA256SUMS: extra.tar.gz" in e for e in rs.verify(out, pub))


def test_provenance_names_the_source_revision_and_toolchain(release):
    out, _, _ = release
    prov = json.loads((out / "provenance.json").read_text())
    assert prov["source_revision"] == "0" * 40
    assert prov["toolchain"]["python"]
    assert set(prov["artifacts"]) == {"aigov_audit", "aigov_py-0.2.1-py3-none-any.whl"}


def test_a_production_looking_key_path_is_refused(tmp_path):
    prod = tmp_path / "keys" / "production-signing.b64"
    prod.parent.mkdir()
    prod.write_text(base64.b64encode(bytes(SigningKey.generate())).decode())
    out = tmp_path / "rel"
    out.mkdir()
    (out / "a").write_bytes(b"x")
    with pytest.raises(rs.RefusedKey):
        rs.sign(out, prod, "0" * 40)
