"""RFC 3161 verification against a locally generated test TSA (fixture only; not a production trust root)."""

import base64
import shutil
import subprocess
from pathlib import Path

import pytest
from aigov_py import rfc3161
from nacl.signing import SigningKey

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not available")


def _run(*args, cwd):
    subprocess.run(list(args), cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("tsa-pki")
    _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=test-root", "-days", "2",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    _run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=test-tsa", cwd=d)
    (d / "tsa.ext").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
    _run("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "tsa.pem", "-days", "2", "-extfile", "tsa.ext", cwd=d)
    (d / "tsa.cnf").write_text(
        "[ tsa ]\ndefault_tsa = tsa_config1\n\n[ tsa_config1 ]\ndir = ./\n"
        "default_policy = 1.2.3.4.5\ndigests = sha256\naccuracy = secs:1\nordering = no\n"
        "tsa_name = yes\ness_cert_id_alg = sha256\nsigner_digest = sha256\ncrypto_device = builtin\nserial = ./tsa_serial\n"
    )
    (d / "tsa_serial").write_text("01\n")
    # A second, unrelated root: its verification must refuse the first TSA's tokens.
    _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", "other.key", "-out", "other.pem", "-subj", "/CN=other-root", "-days", "2",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    return d


def _token_for(pki_dir: Path, signature_b64: str, nonce: int) -> str:
    req = rfc3161.build_timestamp_request(rfc3161.signature_imprint(base64.b64decode(signature_b64)), nonce)
    (pki_dir / "req.tsq").write_bytes(req)
    _run("openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "req.tsq", "-signer", "tsa.pem",
         "-inkey", "tsa.key", "-chain", "ca.pem", "-out", "resp.tsr", cwd=pki_dir)
    return base64.b64encode((pki_dir / "resp.tsr").read_bytes()).decode("ascii")


def _signature(seed: int) -> str:
    return base64.b64encode(SigningKey(bytes([seed]) * 32).sign(b"policy-digest").signature).decode("ascii")


def test_openssl_accepts_our_request_format(pki):
    sig = _signature(7)
    req = rfc3161.build_timestamp_request(rfc3161.signature_imprint(base64.b64decode(sig)), 123456789)
    (pki / "probe.tsq").write_bytes(req)
    out = subprocess.run(["openssl", "ts", "-query", "-in", "probe.tsq", "-text"], cwd=pki,
                         capture_output=True, text=True, check=True)
    assert "Hash Algorithm: sha256" in out.stdout
    assert "Nonce: 0x" in out.stdout


def test_valid_token_verifies_and_yields_gen_time(pki):
    sig = _signature(7)
    nonce = 424242
    token = _token_for(pki, sig, nonce)
    result = rfc3161.verify_signature_timestamp(sig, token, nonce, ca_file=pki / "ca.pem")
    assert result.verified, result.reason
    assert result.gen_time_utc is not None and result.gen_time_utc.tzinfo is not None


def test_token_for_other_signature_is_not_verified(pki):
    sig_a, sig_b = _signature(7), _signature(9)
    token = _token_for(pki, sig_a, 555)
    assert not rfc3161.verify_signature_timestamp(sig_b, token, 555, ca_file=pki / "ca.pem").verified


def test_wrong_nonce_is_not_verified(pki):
    sig = _signature(7)
    token = _token_for(pki, sig, 777)
    assert not rfc3161.verify_signature_timestamp(sig, token, 778, ca_file=pki / "ca.pem").verified


def test_untrusted_root_is_not_verified(pki):
    sig = _signature(7)
    token = _token_for(pki, sig, 888)
    assert not rfc3161.verify_signature_timestamp(sig, token, 888, ca_file=pki / "other.pem").verified


def test_missing_ca_file_is_not_verified_and_gives_no_time(pki):
    sig = _signature(7)
    token = _token_for(pki, sig, 999)
    result = rfc3161.verify_signature_timestamp(sig, token, 999, ca_file=pki / "no-such-ca.pem")
    assert not result.verified and result.gen_time_utc is None


def test_plain_http_tsa_url_is_refused():
    with pytest.raises(ValueError, match="https"):
        rfc3161.request_timestamp("http://tsa.example.invalid/", b"\x30\x00")


# --- Integration with policy archival reports -------------------------------------------------

import json  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

from aigov_py.policy_bundle_signing import (  # noqa: E402
    check_policy_bundle_archival,
    key_id_for_public_key,
    load_trust_from_env_json,
    sign_policy_bundle_ed25519,
)

_SEED = bytes(range(1, 33))
_PK_B64 = base64.b64encode(bytes(SigningKey(_SEED).verify_key)).decode("ascii")
_KID = key_id_for_public_key(bytes(SigningKey(_SEED).verify_key))
_ISSUER = "acme-timestamp"


def _ts_days(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trust_cfg(*, activated_days_ago=10, max_days=90, revoked_days_from_now=None):
    entry = {
        "issuer_id": _ISSUER,
        "pubkeys_base64": [_PK_B64],
        "max_active_signing_key_days": max_days,
        "key_activations": [{"kid": _KID, "activated_at_utc": _ts_days(-activated_days_ago)}],
    }
    if revoked_days_from_now is not None:
        entry["revoked_keys"] = [{"kid": _KID, "revoked_at_utc": _ts_days(revoked_days_from_now)}]
    return load_trust_from_env_json(json.dumps([entry]))


def _signed_with_timestamp(tmp_path: Path, pki: Path, nonce: int = 4242, token_nonce: int | None = None):
    src = tmp_path / "policy.json"
    src.write_text(json.dumps({"schema": "aigov.policy.v1", "issuer": {"issuer_id": _ISSUER}, "rules": []}))
    out = tmp_path / "signed.json"
    sign_policy_bundle_ed25519(
        src,
        out_path=out,
        issuer_id=_ISSUER,
        signer="ci",
        private_key_base64=base64.b64encode(_SEED).decode("ascii"),
        created_at_utc=_ts_days(0),
        trust=_trust_cfg(activated_days_ago=10),
    )
    doc = json.loads(out.read_text(encoding="utf-8"))
    record = doc["signatures"][0]
    token = _token_for(pki, record["signature"]["value"], nonce)
    record["timestamp"] = {"type": "rfc3161", "token_base64": token, "nonce": token_nonce or nonce}
    return doc


def test_verified_timestamp_gives_verified_status(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki)
    (r,) = check_policy_bundle_archival(
        doc, trust=_trust_cfg(activated_days_ago=10), timestamp_ca_file=str(pki / "ca.pem")
    )
    # No expected TSA policy and no revocation data are configured: the time is only partially verified.
    assert r.status == "signature_valid_time_partially_verified"
    assert r.signing_time_verified is True
    assert r.window_at_verified_time == "active"
    assert r.time_trust == "partially_verified"


def test_verified_time_after_revocation_is_reported(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki)
    (r,) = check_policy_bundle_archival(
        doc, trust=_trust_cfg(activated_days_ago=10, revoked_days_from_now=-1), timestamp_ca_file=str(pki / "ca.pem")
    )
    assert r.status == "signed_after_revocation"


def test_verified_time_before_future_revocation_is_not_after_revocation(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki)
    (r,) = check_policy_bundle_archival(
        doc, trust=_trust_cfg(activated_days_ago=10, revoked_days_from_now=1), timestamp_ca_file=str(pki / "ca.pem")
    )
    # Not after the (operator-claimed) key revocation, but the TSA policy and TSA revocation are unconfirmed.
    assert r.status == "signature_valid_time_partially_verified"


def test_verified_time_outside_active_period_is_reported(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki)
    (r,) = check_policy_bundle_archival(
        doc, trust=_trust_cfg(activated_days_ago=200, max_days=90), timestamp_ca_file=str(pki / "ca.pem")
    )
    assert r.status == "signed_outside_active_period"


def test_without_timestamp_the_time_stays_unverified(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki)
    del doc["signatures"][0]["timestamp"]
    (r,) = check_policy_bundle_archival(doc, trust=_trust_cfg(activated_days_ago=10), timestamp_ca_file=str(pki / "ca.pem"))
    assert r.status == "signature_valid_time_unverified"
    assert r.signing_time_verified is False


def test_timestamp_with_wrong_nonce_gives_no_time(tmp_path, pki):
    doc = _signed_with_timestamp(tmp_path, pki, nonce=4242, token_nonce=4243)
    (r,) = check_policy_bundle_archival(doc, trust=_trust_cfg(activated_days_ago=10), timestamp_ca_file=str(pki / "ca.pem"))
    assert r.signing_time_verified is False
    assert r.status == "signature_valid_time_unverified"


REQUEST_VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "rfc3161-request-vectors.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("vector", REQUEST_VECTORS["vectors"], ids=lambda v: v["name"])
def test_request_der_matches_shared_fixture(vector):
    der = rfc3161.build_timestamp_request(bytes.fromhex(vector["message_sha256_hex"]), vector["nonce"])
    assert der.hex() == vector["expected_request_der_hex"]


# --- Long-term validation: TSA certificate expires after the token's genTime -------------------

from datetime import timedelta as _timedelta  # noqa: E402


def _openssl_x509_window(pki_dir: Path, name: str, not_before: datetime, not_after: datetime) -> Path:
    """Issues the TSA certificate with an explicit validity window through `openssl ca -startdate/-enddate`.

    `openssl x509 -not_before/-not_after` exists only in OpenSSL 3.4 and later; the CI runner ships OpenSSL 3.0.
    """
    fmt = "%Y%m%d%H%M%SZ"
    if not (pki_dir / "ca.cnf").exists():
        (pki_dir / "index.txt").write_text("")
        (pki_dir / "ca_serial").write_text("02\n")
        (pki_dir / "ca.cnf").write_text(
            "[ ca ]\ndefault_ca = test_ca\n\n[ test_ca ]\ndir = ./\ndatabase = ./index.txt\nnew_certs_dir = ./\n"
            "serial = ./ca_serial\ncertificate = ./ca.pem\nprivate_key = ./ca.key\ndefault_md = sha256\n"
            "policy = policy_any\nunique_subject = no\ncopy_extensions = none\n\n[ policy_any ]\ncommonName = supplied\n"
        )
        (pki_dir / "tsa_ext.cnf").write_text(
            "[ tsa_ext ]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n"
        )
    _run("openssl", "ca", "-batch", "-config", "ca.cnf", "-in", "tsa.csr", "-out", name, "-extfile", "tsa_ext.cnf",
         "-extensions", "tsa_ext", "-md", "sha256", "-notext", "-startdate", not_before.strftime(fmt),
         "-enddate", not_after.strftime(fmt), cwd=pki_dir)
    return pki_dir / name


def _token_with_signer(pki_dir: Path, signature_b64: str, nonce: int, signer: str) -> str:
    req = rfc3161.build_timestamp_request(rfc3161.signature_imprint(base64.b64decode(signature_b64)), nonce)
    (pki_dir / "w.tsq").write_bytes(req)
    _run("openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "w.tsq", "-signer", signer,
         "-inkey", "tsa.key", "-chain", "ca.pem", "-out", "w.tsr", cwd=pki_dir)
    return base64.b64encode((pki_dir / "w.tsr").read_bytes()).decode("ascii")


def test_token_stays_verifiable_after_tsa_certificate_expires(pki):
    now = datetime.now(timezone.utc)
    short = _openssl_x509_window(pki, "tsa_short.pem", now - _timedelta(seconds=60), now + _timedelta(seconds=12))
    sig, nonce = _signature(11), 31337
    token = _token_with_signer(pki, sig, nonce, short.name)
    # Verified now, inside the window: the baseline.
    assert rfc3161.verify_signature_timestamp(sig, token, nonce, ca_file=pki / "ca.pem").verified
    # Wait until the TSA certificate has expired at the current time.
    import time as _time

    _time.sleep(max(0.0, (now + _timedelta(seconds=15) - datetime.now(timezone.utc)).total_seconds()))
    # The plain OpenSSL check at the current time fails: this is the limit the code now avoids.
    raw = subprocess.run(
        ["openssl", "ts", "-verify", "-in", "w.tsr", "-queryfile", "w.tsq", "-CAfile", "ca.pem"],
        cwd=pki, capture_output=True, text=True,
    )
    assert "Verification: OK" not in raw.stdout + raw.stderr
    # The archival check at genTime still verifies, because the signature and chain were valid then.
    result = rfc3161.verify_signature_timestamp(sig, token, nonce, ca_file=pki / "ca.pem")
    assert result.verified, result.reason


def test_token_from_certificate_not_yet_valid_at_gen_time_is_refused(pki):
    now = datetime.now(timezone.utc)
    future = _openssl_x509_window(pki, "tsa_future.pem", now + _timedelta(hours=1), now + _timedelta(hours=2))
    sig, nonce = _signature(12), 4711
    token = _token_with_signer(pki, sig, nonce, future.name)
    result = rfc3161.verify_signature_timestamp(sig, token, nonce, ca_file=pki / "ca.pem")
    assert not result.verified
    assert result.gen_time_utc is None
