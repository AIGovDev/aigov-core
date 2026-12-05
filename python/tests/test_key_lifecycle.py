"""Key lifecycle for policy signatures: active-period limit, activation record, revocation, archival report."""

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from aigov_py.policy_bundle_signing import (
    check_policy_bundle_archival,
    key_id_for_public_key,
    load_trust_from_env_json,
    sign_policy_bundle_ed25519,
    verify_policy_bundle_ed25519,
)
from nacl.signing import SigningKey

SEED = bytes(range(1, 33))
SK = SigningKey(SEED)
PK_B64 = base64.b64encode(bytes(SK.verify_key)).decode("ascii")
KID = key_id_for_public_key(bytes(SK.verify_key))
ISSUER = "acme-lifecycle"


def _ts(days_from_now: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days_from_now)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trust(*, activated_days_ago=None, max_days=90, revoked=False, record_activation=True):
    entry = {"issuer_id": ISSUER, "pubkeys_base64": [PK_B64]}
    if max_days is not None:
        entry["max_active_signing_key_days"] = max_days
    if record_activation and activated_days_ago is not None:
        entry["key_activations"] = [{"kid": KID, "activated_at_utc": _ts(-activated_days_ago)}]
    if revoked:
        entry["revoked_keys"] = [{"kid": KID, "revoked_at_utc": _ts(-1)}]
    return load_trust_from_env_json(json.dumps([entry]))


def _sign(tmp_path, trust_list):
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
        trust=trust_list,
    )
    return json.loads(out.read_text(encoding="utf-8"))


def test_signing_refused_after_max_active_period(tmp_path):
    with pytest.raises(ValueError, match="max_age_exceeded"):
        _sign(tmp_path, _trust(activated_days_ago=100, max_days=90))


def test_signing_allowed_inside_active_period(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=90))
    assert doc["signatures"][0]["kid"] == KID


def test_live_verification_refused_once_window_has_passed(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=90))
    verify_policy_bundle_ed25519(doc, trust=_trust(activated_days_ago=10, max_days=90))
    with pytest.raises(ValueError, match="max_age_exceeded"):
        verify_policy_bundle_ed25519(doc, trust=_trust(activated_days_ago=200, max_days=90))


def test_live_verification_requires_activation_record_when_limit_configured(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=90))
    with pytest.raises(ValueError, match="no_activation_record"):
        verify_policy_bundle_ed25519(doc, trust=_trust(record_activation=False, max_days=90))


def test_no_limit_configured_means_no_window_check(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=None))
    verify_policy_bundle_ed25519(doc, trust=_trust(activated_days_ago=5000, max_days=None))


def test_archival_reports_lifecycle_without_claiming_signing_time(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=90))
    # Archival verification does not refuse on an expired window; it reports and labels the time.
    (report,) = check_policy_bundle_archival(doc, trust=_trust(activated_days_ago=200, max_days=90))
    assert report.signature_valid is True
    assert report.status == "signature_valid_time_unverified"
    assert report.key_activated_at_utc is not None
    assert report.max_active_signing_key_days == 90
    assert report.signing_time_verified is False


def test_revoked_key_refused_live_and_reported_archival(tmp_path):
    doc = _sign(tmp_path, _trust(activated_days_ago=10, max_days=90))
    with pytest.raises(ValueError, match="revoked"):
        verify_policy_bundle_ed25519(doc, trust=_trust(activated_days_ago=10, max_days=90, revoked=True))
    (report,) = check_policy_bundle_archival(doc, trust=_trust(activated_days_ago=10, max_days=90, revoked=True))
    assert report.status == "key_revoked_time_unverified"


def test_activation_for_unlisted_key_is_rejected_at_load():
    bad = [{
        "issuer_id": ISSUER,
        "pubkeys_base64": [PK_B64],
        "key_activations": [{"kid": "0" * 64, "activated_at_utc": _ts(-1)}],
    }]
    with pytest.raises(ValueError, match="not a listed public key"):
        load_trust_from_env_json(json.dumps(bad))
