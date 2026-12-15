"""TSA policy OID and TSA certificate revocation (explicit CRL data), with a locally generated test PKI.

The PKI is a fixture: a private CA, a TSA signing certificate, and CRLs issued by `openssl ca`.
Nothing here is a production trust root or revocation source.
"""

import base64
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from aigov_py import rfc3161
from nacl.signing import SigningKey

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not available")

POLICY = "1.2.3.4.5"
OTHER_POLICY = "9.9.9.9"


def _run(*args, cwd):
    subprocess.run(list(args), cwd=cwd, check=True, capture_output=True)


class Pki:
    def __init__(self, d: Path):
        self.d = d
        _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=test-root", "-days", "2",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
        (d / "index.txt").write_text("")
        (d / "crlnumber").write_text("1000\n")
        (d / "serial").write_text("01\n")
        (d / "ca.cnf").write_text(
            "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = ./\ndatabase = ./index.txt\n"
            "new_certs_dir = ./\ncrlnumber = ./crlnumber\nserial = ./serial\ndefault_md = sha256\n"
            "default_crl_days = 1\nunique_subject = no\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n"
        )
        _run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=test-tsa", cwd=d)
        (d / "tsa.ext").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
        _run("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", "tsa.pem", "-days", "2", "-extfile", "tsa.ext", cwd=d)
        (d / "tsa.cnf").write_text(
            f"[ tsa ]\ndefault_tsa = c1\n\n[ c1 ]\ndir = ./\ndefault_policy = {POLICY}\ndigests = sha256\n"
            "accuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_alg = sha256\nsigner_digest = sha256\ncrypto_device = builtin\nserial = ./tsa_serial\n"
        )
        (d / "tsa_serial").write_text("01\n")
        # A second CA whose CRLs must not be trusted for this TSA.
        _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", "other.key", "-out", "other.pem", "-subj", "/CN=other-root", "-days", "2",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)

    def revoke_tsa(self):
        _run("openssl", "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke", "tsa.pem", cwd=self.d)

    def crl(self, name: str) -> Path:
        _run("openssl", "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl", "-out", name, cwd=self.d)
        return self.d / name

    def token(self, sig_b64: str, nonce: int) -> str:
        req = rfc3161.build_timestamp_request(rfc3161.signature_imprint(base64.b64decode(sig_b64)), nonce)
        (self.d / "t.tsq").write_bytes(req)
        _run("openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "t.tsq", "-signer", "tsa.pem",
             "-inkey", "tsa.key", "-chain", "ca.pem", "-out", "t.tsr", cwd=self.d)
        return base64.b64encode((self.d / "t.tsr").read_bytes()).decode("ascii")


@pytest.fixture
def pki(tmp_path):
    return Pki(tmp_path)


def _sig(seed: int) -> str:
    return base64.b64encode(SigningKey(bytes([seed]) * 32).sign(b"policy-digest").signature).decode("ascii")


def _verify(pki: Pki, sig: str, token: str, nonce: int, **kw):
    return rfc3161.verify_signature_timestamp(sig, token, nonce, ca_file=pki.d / "ca.pem", **kw)


# --- Policy OID -------------------------------------------------------------------------------

def test_policy_oid_match_gives_full_trust_when_revocation_is_also_confirmed(pki):
    sig = _sig(1)
    token = pki.token(sig, 101)
    time.sleep(1.1)
    crl = pki.crl("good.crl")  # issued after genTime, lists nothing
    r = _verify(pki, sig, token, 101, expected_policy_oid=POLICY, crl_files=[crl])
    assert r.policy_oid == POLICY
    assert r.policy_status == rfc3161.POLICY_MATCHED
    assert r.revocation_status == rfc3161.REVOCATION_NOT_REVOKED
    assert r.time_trust == rfc3161.TRUST_VERIFIED
    assert r.verified


def test_policy_oid_mismatch_rejects_the_time(pki):
    sig = _sig(2)
    token = pki.token(sig, 202)
    r = _verify(pki, sig, token, 202, expected_policy_oid=OTHER_POLICY)
    assert r.policy_status == rfc3161.POLICY_MISMATCHED
    assert r.time_trust == rfc3161.TRUST_REJECTED
    assert not r.verified


def test_without_expected_policy_the_policy_is_not_claimed_as_verified(pki):
    sig = _sig(3)
    token = pki.token(sig, 303)
    r = _verify(pki, sig, token, 303)
    assert r.policy_status == rfc3161.POLICY_NOT_CONFIGURED
    assert r.time_trust == rfc3161.TRUST_PARTIAL
    assert "not checked" in r.reason


# --- TSA certificate revocation ---------------------------------------------------------------

def test_certificate_revoked_before_gen_time_is_rejected(pki):
    pki.revoke_tsa()
    time.sleep(1.1)  # the revocation date must lie strictly before genTime
    sig = _sig(4)
    token = pki.token(sig, 404)
    crl = pki.crl("revoked.crl")
    r = _verify(pki, sig, token, 404, crl_files=[crl])
    assert r.revocation_status == rfc3161.REVOCATION_REVOKED
    assert r.time_trust == rfc3161.TRUST_REJECTED
    assert not r.verified


def test_certificate_revoked_only_after_gen_time_is_not_revoked_at_gen_time(pki):
    sig = _sig(5)
    token = pki.token(sig, 505)
    time.sleep(1.1)
    pki.revoke_tsa()
    crl = pki.crl("later.crl")
    r = _verify(pki, sig, token, 505, expected_policy_oid=POLICY, crl_files=[crl])
    assert r.revocation_status == rfc3161.REVOCATION_NOT_REVOKED
    assert r.time_trust == rfc3161.TRUST_VERIFIED


def test_missing_revocation_data_gives_unknown_not_full_trust(pki):
    sig = _sig(6)
    token = pki.token(sig, 606)
    r = _verify(pki, sig, token, 606, expected_policy_oid=POLICY)
    assert r.revocation_status == rfc3161.REVOCATION_UNKNOWN
    assert r.time_trust == rfc3161.TRUST_PARTIAL
    assert "no revocation data" in r.reason


def test_stale_crl_issued_before_gen_time_gives_unknown(pki):
    stale = pki.crl("stale.crl")  # issued before the token
    time.sleep(1.1)
    sig = _sig(7)
    token = pki.token(sig, 707)
    r = _verify(pki, sig, token, 707, expected_policy_oid=POLICY, crl_files=[stale])
    assert r.revocation_status == rfc3161.REVOCATION_UNKNOWN
    assert r.time_trust == rfc3161.TRUST_PARTIAL


def test_crl_signed_by_another_ca_is_not_used(pki):
    sig = _sig(8)
    token = pki.token(sig, 808)
    time.sleep(1.1)
    crl = pki.crl("ok.crl")
    r = rfc3161.verify_signature_timestamp(
        sig, token, 808, ca_file=pki.d / "other.pem", expected_policy_oid=POLICY, crl_files=[crl]
    )
    # The token itself fails against the other CA, so nothing is trusted.
    assert not r.verified
    assert r.time_trust == rfc3161.TRUST_NOT_VERIFIED


def test_unverifiable_crl_gives_unknown(pki):
    sig = _sig(9)
    token = pki.token(sig, 909)
    time.sleep(1.1)
    crl = pki.crl("bad.crl")
    tampered = crl.read_text().replace("-----END X509 CRL-----", "")
    bad = pki.d / "tampered.crl"
    bad.write_text(tampered)
    r = _verify(pki, sig, token, 909, expected_policy_oid=POLICY, crl_files=[bad])
    assert r.revocation_status == rfc3161.REVOCATION_UNKNOWN
    assert r.time_trust == rfc3161.TRUST_PARTIAL


def test_archival_status_vocabulary_matches_the_trust_level():
    from datetime import datetime, timezone

    from aigov_py.policy_bundle_signing import archival_status

    t = datetime(2026, 12, 4, tzinfo=timezone.utc)
    common = dict(revoked_at=None, window_at_verified_time="active")
    assert archival_status(signature_valid=False, key_revoked=False, verified_time=None, window_at_verified_time=None,
                           revoked_at=None, time_trust="none") == "invalid"
    assert archival_status(signature_valid=True, key_revoked=False, verified_time=t, time_trust="rejected",
                           **common) == "timestamp_rejected"
    assert archival_status(signature_valid=True, key_revoked=False, verified_time=t, time_trust="partially_verified",
                           **common) == "signature_valid_time_partially_verified"
    assert archival_status(signature_valid=True, key_revoked=False, verified_time=t, time_trust="verified",
                           **common) == "signature_valid_time_verified"
    assert archival_status(signature_valid=True, key_revoked=True, verified_time=None, window_at_verified_time=None,
                           revoked_at=None, time_trust="none") == "key_revoked_time_unverified"
    assert archival_status(signature_valid=True, key_revoked=False, verified_time=None, window_at_verified_time=None,
                           revoked_at=None, time_trust="none") == "signature_valid_time_unverified"
