"""Adversarial review tests for the Python trust boundaries (G13). Each test names one bypass or ambiguity and asserts that it is refused.

Covered: the executor's acceptance rule (epoch types, signature domain, tampering, authority unavailable), the key registry's operator
and root boundaries (revoked operators, unknown identities, stale versions, non-root installs), and the trust file's permissions.

Each test is a negative control: a refusal is the expected result. A test that fails here is a confirmed defect, and it is recorded in
docs/audit/adversarial-review-2026-12-01.md with the fix that made it pass.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from _registry_world import World, write_secret_file
from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aigov_py import fencing_authority as fa  # noqa: E402
from aigov_py.canonical_json import canonical_bytes  # noqa: E402
from aigov_py.trusted import keys as K  # noqa: E402


class FixedAuthority:
    """Stands in for the quorum read. ``current`` returns the epoch and holder given at construction, or raises."""

    def __init__(self, epoch=1, node="core-a", error: Exception | None = None) -> None:
        self._value = None if epoch is None else (epoch, node)
        self._error = error

    def current(self):
        if self._error is not None:
            raise self._error
        return self._value


def _signed(payload: dict, seed: bytes) -> dict:
    sig = SigningKey(seed).sign(fa.AUTHORIZATION_DOMAIN + canonical_bytes(payload)).signature
    import base64

    return {"payload": payload, "signature": base64.b64encode(sig).decode()}


def _pinned(seed: bytes) -> str:
    import base64

    return base64.b64encode(SigningKey(seed).verify_key.encode()).decode()


@pytest.fixture()
def core_key():
    return SigningKey.generate().encode()


def _payload(epoch) -> dict:
    p = {"tenant": "t1", "call_id": "call-1", "approval": "appr-1", "issued_at_utc": "2026-12-01T00:00:00+00:00"}
    if epoch is not None:
        p["fencing_epoch"] = epoch
    return p


def test_a_genuine_epoch_one_authorization_is_accepted(core_key):
    """Control: the same rule that the negative cases below must not be fooled by."""
    signed = _signed(_payload(1), core_key)
    assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is True


def test_a_boolean_epoch_is_not_an_epoch(core_key):
    """Python treats True as 1. The Core never signs a boolean, but a payload that carries one must still be refused."""
    signed = _signed(_payload(True), core_key)
    assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is False


def test_a_zero_or_negative_epoch_is_refused_even_when_it_matches_nothing(core_key):
    for bad in (0, -1):
        signed = _signed(_payload(bad), core_key)
        assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is False, bad


def test_a_missing_epoch_is_refused(core_key):
    signed = _signed(_payload(None), core_key)
    assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is False


def test_an_epoch_changed_after_signing_breaks_the_signature(core_key):
    signed = _signed(_payload(1), core_key)
    signed["payload"]["fencing_epoch"] = 2
    assert fa.authorization_accepted(FixedAuthority(epoch=2), signed, _pinned(core_key)) is False


def test_a_signature_over_the_bare_payload_without_the_domain_prefix_is_refused(core_key):
    """Domain separation: a signature made for another purpose over the same canonical bytes must not authorize execution."""
    import base64

    payload = _payload(1)
    sig = SigningKey(core_key).sign(canonical_bytes(payload)).signature
    signed = {"payload": payload, "signature": base64.b64encode(sig).decode()}
    assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is False


def test_a_signature_from_another_key_is_refused(core_key):
    other = SigningKey.generate().encode()
    signed = _signed(_payload(1), other)
    assert fa.authorization_accepted(FixedAuthority(epoch=1), signed, _pinned(core_key)) is False


def test_an_unavailable_authority_raises_and_never_accepts(core_key):
    signed = _signed(_payload(1), core_key)
    with pytest.raises(fa.AuthorityUnavailable):
        fa.authorization_accepted(FixedAuthority(error=fa.AuthorityUnavailable("quorum")), signed, _pinned(core_key))


def test_a_stale_epoch_is_refused_after_a_transfer(core_key):
    signed = _signed(_payload(1), core_key)
    assert fa.authorization_accepted(FixedAuthority(epoch=2, node="core-b"), signed, _pinned(core_key)) is False


def test_no_holder_means_no_acceptance(core_key):
    signed = _signed(_payload(1), core_key)
    assert fa.authorization_accepted(FixedAuthority(epoch=None), signed, _pinned(core_key)) is False


# --- key registry boundaries --------------------------------------------------------------------------------------------


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path / "w", registry_id="adv-org")
    w.install_operator("ops-admin")
    return w


@pytest.mark.parametrize("identity", ["../escape", "bad name", "tab\tname", "x" * 129, "", "a\nb"])
def test_an_operator_identity_outside_the_allowed_pattern_is_refused(world, identity):
    world.reg.refresh()
    req = K.KeyRegistry.sign_request(K.KeyRegistry.new_request(
        op="operator_install", actor="root-a", expected_version=world.reg.version,
        identity=identity, public_key_b64=K.new_signing_seed()[1], roles=["keyadmin"]), world.root_seed)
    with pytest.raises(K.KeyRegistryError):
        world.reg.apply(req)


def test_an_operator_cannot_install_another_operator(world):
    """Only a root may install an operator. A keyadmin signing an install must be refused as not authorized for that operation."""
    world.reg.refresh()
    req = K.KeyRegistry.sign_request(K.KeyRegistry.new_request(
        op="operator_install", actor="ops-admin", expected_version=world.reg.version,
        identity="rogue", public_key_b64=K.new_signing_seed()[1], roles=["keyadmin"]), world.operators["ops-admin"])
    with pytest.raises(K.KeyRegistryError) as exc:
        world.reg.apply(req)
    assert exc.value.code in ("operator_not_authorized", "root_not_authorized"), exc.value.code


def test_a_revoked_operator_is_refused_for_every_later_request(world):
    world.install_operator("ops-revoked")
    world.root_op("operator_revoke", identity="ops-revoked")
    world.reg.refresh()
    seed = world.operators["ops-revoked"]
    req = K.KeyRegistry.sign_request(K.KeyRegistry.new_request(
        op="register", actor="ops-revoked", expected_version=world.reg.version, kid="late-key",
        purpose="execution_authorization", public_key_b64=K.new_signing_seed()[1], owner="authz"), seed)
    with pytest.raises(K.KeyRegistryError) as exc:
        world.reg.apply(req)
    assert exc.value.code == "operator_not_authorized", exc.value.code


def test_a_request_built_against_an_old_version_is_refused_as_a_conflict(world):
    world.reg.refresh()
    stale_version = world.reg.version
    world.op("ops-admin", "register", kid="k-1", purpose="execution_authorization",
             public_key_b64=K.new_signing_seed()[1], owner="authz")
    world.reg.refresh()
    req = K.KeyRegistry.sign_request(K.KeyRegistry.new_request(
        op="register", actor="ops-admin", expected_version=stale_version, kid="k-2",
        purpose="execution_authorization", public_key_b64=K.new_signing_seed()[1], owner="authz"),
        world.operators["ops-admin"])
    with pytest.raises(K.KeyRegistryError) as exc:
        world.reg.apply(req)
    assert exc.value.code == "version_conflict", exc.value.code


def test_a_replayed_request_with_the_same_nonce_is_refused(world):
    world.reg.refresh()
    req = K.KeyRegistry.sign_request(K.KeyRegistry.new_request(
        op="register", actor="ops-admin", expected_version=world.reg.version, kid="k-r",
        purpose="execution_authorization", public_key_b64=K.new_signing_seed()[1], owner="authz"),
        world.operators["ops-admin"])
    world.reg.apply(req)
    world.reg.refresh()
    # The same signed request, re-submitted: the version has moved on, so it is refused before its nonce is even considered.
    with pytest.raises(K.KeyRegistryError):
        world.reg.apply(req)


def test_a_trust_file_readable_by_others_is_refused(tmp_path):
    w = World(tmp_path / "perm", registry_id="adv-org")
    import os

    os.chmod(w.trust_path, 0o644)
    with pytest.raises(K.KeyRegistryError) as exc:
        K.TrustConfig.load(w.trust_path)
    assert exc.value.code == "trust_config_permissions", exc.value.code


def test_a_trust_file_naming_no_current_root_is_refused(tmp_path):
    doc = {"schema": K.TRUST_SCHEMA, "registry_id": "adv-org",
           "roots": [{"kid": "root-a", "public_key_b64": K.new_signing_seed()[1], "status": "retired", "retired_after_seq": 5}]}
    p = tmp_path / "trust.json"
    write_secret_file(p, json.dumps(doc))
    with pytest.raises(K.KeyRegistryError) as exc:
        K.TrustConfig.load(p)
    assert exc.value.code == "trust_config_invalid", exc.value.code
