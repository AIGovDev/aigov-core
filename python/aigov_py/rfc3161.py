"""RFC 3161 trusted timestamps over a signature, with explicit trust configuration.

What this module does:
- builds a TimeStampReq (DER) for the SHA-256 of a signature value, with a nonce;
- optionally posts it to a TSA URL that the caller configures explicitly;
- verifies a TimeStampResp with ``openssl ts -verify`` against a CA file the caller configures.
  OpenSSL checks the TSA signature, the certificate chain, the timeStamping purpose, the message
  imprint, and the nonce (via the query file).

What it does NOT do:
- choose a TSA or trust root for the operator (no default endpoint or CA exists here);
- trust the signer's own ``created_at_utc``. Only a verified token's genTime is a timestamp.

Results are one of: ``verified`` (token chains to the configured CA, imprint and nonce match, and
genTime is available) or ``not_verified`` with a reason. A not-verified result never implies a time.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shutil
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

STATUS_VERIFIED = "verified"
STATUS_NOT_VERIFIED = "not_verified"

_SHA256_OID = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative INTEGER not supported")
    b = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def build_timestamp_request(message_sha256: bytes, nonce: int) -> bytes:
    """DER TimeStampReq for ``message_sha256`` (32 bytes), with certReq TRUE and the given nonce."""
    if len(message_sha256) != 32:
        raise ValueError("message imprint must be a SHA-256 digest (32 bytes)")
    alg = _tlv(0x30, _SHA256_OID + b"\x05\x00")
    imprint = _tlv(0x30, alg + _tlv(0x04, message_sha256))
    body = _integer(1) + imprint + _integer(nonce) + b"\x01\x01\xff"
    return _tlv(0x30, body)


def signature_imprint(signature_bytes: bytes) -> bytes:
    """The message imprint the TSA is asked to sign: SHA-256 of the raw signature value."""
    return hashlib.sha256(signature_bytes).digest()


def request_timestamp(tsa_url: str, request_der: bytes, *, timeout: float = 20.0) -> bytes:
    """POST a TimeStampReq to an explicitly configured TSA URL. Returns the DER response."""
    if not tsa_url.startswith("https://"):
        raise ValueError("TSA URL must be https (explicit operator configuration)")
    req = urllib.request.Request(
        tsa_url,
        data=request_der,
        headers={"Content-Type": "application/timestamp-query"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - URL is operator-configured
        return resp.read()


@dataclass(frozen=True)
class TimestampResult:
    status: str
    gen_time_utc: Optional[datetime]
    reason: str

    @property
    def verified(self) -> bool:
        return self.status == STATUS_VERIFIED


def _openssl() -> Optional[str]:
    return shutil.which("openssl")


def _gen_time_from_text(text: str) -> Optional[datetime]:
    """genTime from `openssl ts -reply -text`. The value is inside the TSA-signed TSTInfo."""
    for line in text.splitlines():
        if line.strip().startswith("Time stamp:"):
            # OpenSSL pads single-digit days with a space ("Dec  3"); normalise whitespace first.
            raw = " ".join(line.split("Time stamp:", 1)[1].split())
            try:
                return datetime.strptime(raw.removesuffix(" GMT"), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
            except ValueError:
                return None
    return None


def verify_timestamp_response(
    response_der: bytes,
    request_der: bytes,
    *,
    ca_file: str | Path,
    untrusted_file: str | Path | None = None,
) -> TimestampResult:
    """Verify a TimeStampResp against the request and an explicitly configured CA file.

    The TSA certificate and chain are checked at the token's genTime (`-attime`), not at the current
    time. A token issued while the TSA certificate was valid therefore stays verifiable after that
    certificate has expired. Without this, `openssl ts -verify` reports "certificate has expired".
    The genTime is read from the TSA-signed TSTInfo; the CMS signature is verified with that time, so a
    different time cannot be substituted without breaking the signature. Revocation is not checked here.
    """
    exe = _openssl()
    if exe is None:
        return TimestampResult(STATUS_NOT_VERIFIED, None, "openssl not available: cannot verify TSA signature")
    if not Path(ca_file).is_file():
        return TimestampResult(STATUS_NOT_VERIFIED, None, "configured CA file does not exist")
    with tempfile.TemporaryDirectory() as tmp:
        q, r = Path(tmp, "req.tsq"), Path(tmp, "resp.tsr")
        q.write_bytes(request_der)
        r.write_bytes(response_der)
        shown = subprocess.run([exe, "ts", "-reply", "-in", str(r), "-text"], capture_output=True, text=True, check=False)
        gen = _gen_time_from_text(shown.stdout)
        if gen is None:
            return TimestampResult(STATUS_NOT_VERIFIED, None, "verified token has no readable genTime")
        cmd = [
            exe, "ts", "-verify", "-in", str(r), "-queryfile", str(q), "-CAfile", str(ca_file),
            "-attime", str(int(gen.timestamp())),
        ]
        if untrusted_file is not None:
            cmd += ["-untrusted", str(untrusted_file)]
        ok = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if ok.returncode != 0 or "Verification: OK" not in (ok.stdout + ok.stderr):
            return TimestampResult(STATUS_NOT_VERIFIED, None, "TSA response did not verify against the configured CA at its genTime")
    return TimestampResult(STATUS_VERIFIED, gen, "TSA token verified against configured CA at its genTime")


def new_timestamp_request(signature_value_b64: str) -> dict:
    """Build the TimeStampReq for a signature. Returns {"nonce": int, "request_der": bytes}.

    The caller stores the nonce with the record; verification rebuilds the request from the nonce.
    """
    sig = base64.b64decode(signature_value_b64)
    nonce = secrets.randbits(62) | 1
    return {"nonce": nonce, "request_der": build_timestamp_request(signature_imprint(sig), nonce)}


def verify_signature_timestamp(
    signature_value_b64: str,
    token_base64: str,
    nonce: int,
    *,
    ca_file: str | Path,
    untrusted_file: str | Path | None = None,
) -> TimestampResult:
    """Verify that a TSA token covers the imprint of this signature, the stored nonce, and the CA."""
    sig = base64.b64decode(signature_value_b64)
    request_der = build_timestamp_request(signature_imprint(sig), int(nonce))
    response = base64.b64decode(token_base64)
    return verify_timestamp_response(response, request_der, ca_file=ca_file, untrusted_file=untrusted_file)
