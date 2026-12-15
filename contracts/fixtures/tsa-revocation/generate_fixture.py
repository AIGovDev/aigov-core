"""Regenerate the shared TSA-revocation fixture (test PKI only; not a production CA or CRL source).

Writes public artifacts next to this file: CA and TSA certificates, CRLs, RFC 3161 tokens, and manifest.json.
Private keys are created in a temporary directory and removed when the script exits; they are never stored here.

The tokens and CRLs are issued in an order that fixes the facts the tests check:
  token-stale   is issued after crl-stale  (the CRL is older than genTime and does not list tsa.pem)
  token-valid   is issued before crl-not-revoked and crl-later (both list nothing at genTime)
  tsa.pem is revoked after token-valid (revocation date later than its genTime): crl-later lists it
  tsa-rev.pem is revoked before token-revoked is issued: crl-revoked lists it at or before genTime
"""

import base64
import hashlib
import json
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
POLICY = "1.2.3.4.5"
SIG_B64 = base64.b64encode(bytes([7]) * 64).decode("ascii")


def sh(*args, cwd):
    subprocess.run(list(args), cwd=cwd, check=True, capture_output=True)


def imprint(sig_b64):
    return hashlib.sha256(base64.b64decode(sig_b64)).digest()


def der_request(digest, nonce):
    import sys

    sys.path.insert(0, str(HERE.parents[2] / "python"))
    from aigov_py.rfc3161 import build_timestamp_request

    return build_timestamp_request(digest, nonce)


def token(d: Path, name: str, signer: str, key: str, nonce: int) -> bytes:
    (d / f"{name}.tsq").write_bytes(der_request(imprint(SIG_B64), nonce))
    sh("openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", f"{name}.tsq", "-signer", signer,
       "-inkey", key, "-chain", "ca.pem", "-out", f"{name}.tsr", cwd=d)
    return (d / f"{name}.tsr").read_bytes()


def crl(d: Path, name: str) -> bytes:
    sh("openssl", "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-gencrl", "-out", name, cwd=d)
    return (d / name).read_bytes()


def main():
    with tempfile.TemporaryDirectory(prefix="tsa-revocation-fixture-") as tmp:
        d = Path(tmp)
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=aigov-test-root (fixture)", "-days", "3650",
           "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-keyout", "other.key", "-out", "other-ca.pem", "-subj", "/CN=aigov-test-other-root (fixture)", "-days", "3650",
           "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
        (d / "index.txt").write_text("")
        (d / "crlnumber").write_text("1000\n")
        (d / "serial").write_text("01\n")
        (d / "ca.cnf").write_text(
            "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = ./\ndatabase = ./index.txt\nnew_certs_dir = ./\n"
            "crlnumber = ./crlnumber\nserial = ./serial\ndefault_md = sha256\ndefault_crl_days = 3650\n"
            "unique_subject = no\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n")
        (d / "tsa.ext").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
        (d / "tsa.cnf").write_text(
            f"[ tsa ]\ndefault_tsa = c1\n\n[ c1 ]\ndir = ./\ndefault_policy = {POLICY}\ndigests = sha256\n"
            "accuracy = secs:1\nordering = no\ntsa_name = yes\ness_cert_id_alg = sha256\nserial = ./tsa_serial\n")
        (d / "tsa_serial").write_text("01\n")
        window = ("20260601000000Z", "20270601000000Z")
        for key, cert in (("tsa", "tsa.pem"), ("tsa-rev", "tsa-rev.pem")):
            sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
               "-keyout", f"{key}.key", "-out", f"{key}.csr", "-subj", f"/CN=aigov-test-tsa {key} (fixture)", cwd=d)
            sh("openssl", "x509", "-req", "-in", f"{key}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
               "-out", cert, "-extfile", "tsa.ext", "-not_before", window[0], "-not_after", window[1], cwd=d)

        crl_stale = crl(d, "crl-stale.pem")                       # before any token; does not list tsa.pem
        time.sleep(1.1)
        tok_stale = token(d, "token-stale", "tsa.pem", "tsa.key", 1001)      # genTime after crl-stale.lastUpdate
        time.sleep(1.1)
        tok_valid = token(d, "token-valid", "tsa.pem", "tsa.key", 1002)
        time.sleep(1.1)
        crl_not_revoked = crl(d, "crl-not-revoked.pem")           # lastUpdate after genTime of token-valid
        time.sleep(1.1)
        sh("openssl", "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke", "tsa-rev.pem", cwd=d)
        time.sleep(1.1)
        tok_revoked = token(d, "token-revoked", "tsa-rev.pem", "tsa-rev.key", 1003)  # genTime after the tsa-rev revocation
        time.sleep(1.1)
        crl_revoked = crl(d, "crl-revoked.pem")                   # lists tsa-rev at or before genTime
        time.sleep(1.1)
        sh("openssl", "ca", "-config", "ca.cnf", "-cert", "ca.pem", "-keyfile", "ca.key", "-revoke", "tsa.pem", cwd=d)
        crl_later = crl(d, "crl-later.pem")                       # lists tsa.pem revoked after token-valid's genTime
        # CRL signed by the other root (no entries), to show a CRL from another CA is not used.
        (d / "other.cnf").write_text(
            "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndir = ./\ndatabase = ./other-index.txt\nnew_certs_dir = ./\n"
            "crlnumber = ./other-crlnumber\nserial = ./other-serial\ndefault_md = sha256\ndefault_crl_days = 3650\n"
            "unique_subject = no\npolicy = policy_any\n[ policy_any ]\ncommonName = supplied\n")
        (d / "other-index.txt").write_text("")
        (d / "other-crlnumber").write_text("2000\n")
        (d / "other-serial").write_text("01\n")
        sh("openssl", "ca", "-config", "other.cnf", "-cert", "other-ca.pem", "-keyfile", "other.key", "-gencrl",
           "-out", "crl-other-ca.pem", cwd=d)
        crl_other = (d / "crl-other-ca.pem").read_bytes()

        for name, data in {
            "crl-stale.pem": crl_stale, "crl-not-revoked.pem": crl_not_revoked, "crl-revoked.pem": crl_revoked,
            "crl-later.pem": crl_later, "crl-other-ca.pem": crl_other,
        }.items():
            (HERE / name).write_bytes(data)
        for name, data in {"token-stale.tsr": tok_stale, "token-valid.tsr": tok_valid, "token-revoked.tsr": tok_revoked}.items():
            (HERE / name).write_bytes(data)
        for name in ("ca.pem", "other-ca.pem", "tsa.pem", "tsa-rev.pem"):
            (HERE / name).write_bytes((d / name).read_bytes())

        manifest = {
            "schema": "aigov.tsa_revocation_fixture.v1",
            "description": "Test PKI for TSA policy and revocation. Not a production trust root, CA, or CRL source.",
            "signature_value_b64": SIG_B64,
            "expected_policy_oid": POLICY,
            "tokens": {
                "token-valid.tsr": {"nonce": 1002, "signer": "tsa.pem"},
                "token-stale.tsr": {"nonce": 1001, "signer": "tsa.pem"},
                "token-revoked.tsr": {"nonce": 1003, "signer": "tsa-rev.pem"},
            },
            "scenarios": [
                {"name": "not_revoked_crl_issued_after_gen_time", "token": "token-valid.tsr", "crls": ["crl-not-revoked.pem"],
                 "expected_policy": "matched", "expected_revocation": "not_revoked", "expected_time_trust": "verified"},
                {"name": "revoked_only_after_gen_time", "token": "token-valid.tsr", "crls": ["crl-later.pem"],
                 "expected_policy": "matched", "expected_revocation": "not_revoked", "expected_time_trust": "verified"},
                {"name": "revoked_at_or_before_gen_time", "token": "token-revoked.tsr", "crls": ["crl-revoked.pem"],
                 "expected_policy": "matched", "expected_revocation": "revoked", "expected_time_trust": "rejected"},
                {"name": "stale_crl_before_gen_time", "token": "token-stale.tsr", "crls": ["crl-stale.pem"],
                 "expected_policy": "matched", "expected_revocation": "unknown", "expected_time_trust": "partially_verified"},
                {"name": "no_revocation_data", "token": "token-valid.tsr", "crls": [],
                 "expected_policy": "matched", "expected_revocation": "unknown", "expected_time_trust": "partially_verified"},
                {"name": "crl_from_other_ca", "token": "token-valid.tsr", "crls": ["crl-other-ca.pem"],
                 "expected_policy": "matched", "expected_revocation": "unknown", "expected_time_trust": "partially_verified"},
                {"name": "policy_mismatch", "token": "token-valid.tsr", "crls": ["crl-not-revoked.pem"],
                 "expected_policy_oid": "9.9.9.9", "expected_policy": "mismatched", "expected_revocation": "not_revoked",
                 "expected_time_trust": "rejected"},
            ],
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("fixture written to", HERE)


if __name__ == "__main__":
    main()
