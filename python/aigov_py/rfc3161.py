"""RFC 3161 trusted timestamps over a signature, with explicit trust configuration.

What this module verifies, and with what:
- Token chain, imprint, nonce: ``openssl ts -verify`` against a CA file the operator configures (plus
  optional untrusted intermediates). The TSA certificate and chain are checked **at the token's genTime**
  (``-attime``), so a token stays verifiable after the TSA certificate later expires.
- Policy: the TSTInfo policy OID is compared with ``expected_policy_oid`` when the operator sets it.
  Without it the policy is recorded as ``not_configured``. Nothing here claims a policy was verified.
- Revocation of the TSA signing certificate: from operator-supplied PEM CRLs (``crl_files``), each verified
  against the configured CA. OCSP is not implemented. A CRL covers genTime only if its ``Last Update`` is at
  or after genTime. A listed serial with a revocation date at or before genTime means revoked. Missing,
  unverifiable, or non-covering CRLs give ``unknown``.

Trust levels (``TimestampResult.time_trust``):
- ``verified``: token verified, policy matched, certificate not revoked at genTime.
- ``partially_verified``: token verified, but the policy is not checked or revocation is unknown.
- ``rejected``: token verified, but the TSA certificate was revoked at genTime, or the policy mismatched.
- ``not_verified``: the token itself did not verify.

What it does NOT do: choose a TSA, a CA, a CRL source, or an expected policy. No endpoint is a default.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import shutil
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

STATUS_VERIFIED = "verified"
STATUS_NOT_VERIFIED = "not_verified"

POLICY_MATCHED = "matched"
POLICY_MISMATCHED = "mismatched"
POLICY_NOT_CONFIGURED = "not_configured"
POLICY_NOT_CHECKED = "not_checked"

REVOCATION_NOT_REVOKED = "not_revoked"
REVOCATION_REVOKED = "revoked"
REVOCATION_UNKNOWN = "unknown"
REVOCATION_NOT_CHECKED = "not_checked"

TRUST_VERIFIED = "verified"
TRUST_PARTIAL = "partially_verified"
TRUST_REJECTED = "rejected"
TRUST_NOT_VERIFIED = "not_verified"

_SHA256_OID = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1 with tag and length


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
    policy_status: str = POLICY_NOT_CHECKED
    revocation_status: str = REVOCATION_NOT_CHECKED
    policy_oid: Optional[str] = None
    signer_serial: Optional[str] = None

    @property
    def time_trust(self) -> str:
        if self.status != STATUS_VERIFIED:
            return TRUST_NOT_VERIFIED
        if self.revocation_status == REVOCATION_REVOKED or self.policy_status == POLICY_MISMATCHED:
            return TRUST_REJECTED
        if self.revocation_status == REVOCATION_NOT_REVOKED and self.policy_status == POLICY_MATCHED:
            return TRUST_VERIFIED
        return TRUST_PARTIAL

    @property
    def verified(self) -> bool:
        """True when the token may be used as a time source (fully or partially verified)."""
        return self.time_trust in (TRUST_VERIFIED, TRUST_PARTIAL)


def _openssl() -> Optional[str]:
    return shutil.which("openssl")


def _run(exe: str, args: Sequence[str]) -> subprocess.CompletedProcess:
    return subprocess.run([exe, *args], capture_output=True, text=True, check=False)


def _parse_openssl_time(raw: str) -> Optional[datetime]:
    """Times as printed by OpenSSL ("Dec  3 16:59:01 2026 GMT"). Whitespace is normalised first."""
    text = " ".join(raw.split()).removesuffix(" GMT")
    try:
        return datetime.strptime(text, "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _labelled(text: str, label: str) -> Optional[str]:
    for line in text.splitlines():
        t = line.strip()
        if t.startswith(label):
            return t[len(label):].strip()
    return None


def _gen_time_from_text(text: str) -> Optional[datetime]:
    """genTime from `openssl ts -reply -text`. The value lies inside the TSA-signed TSTInfo."""
    raw = _labelled(text, "Time stamp:")
    return _parse_openssl_time(raw) if raw else None


def _policy_oid_from_text(text: str) -> Optional[str]:
    return _labelled(text, "Policy OID:") or None


def _normalize_serial(value: str) -> str:
    v = value.strip().lower()
    if v.startswith("0x"):
        v = v[2:]
    return v.lstrip("0") or "0"


def _signer_serial(exe: str, token_der: Path) -> Optional[str]:
    """Serial of the SignerInfo certificate in the TimeStampToken (the TSA signing certificate)."""
    out = _run(exe, ["cms", "-cmsout", "-print", "-inform", "DER", "-in", str(token_der)])
    if out.returncode != 0:
        return None
    seen_signer = False
    for line in out.stdout.splitlines():
        if "issuerAndSerialNumber" in line:
            seen_signer = True
            continue
        if seen_signer and "serialNumber:" in line:
            return _normalize_serial(line.split("serialNumber:", 1)[1])
    return None


def _crl_status(exe: str, crl: Path, ca_file: Path, gen: datetime, serial: str) -> tuple[str, str]:
    """(revocation_status, detail) from one PEM CRL. Only a CRL that verifies against the CA is used."""
    ver = _run(exe, ["crl", "-in", str(crl), "-CAfile", str(ca_file), "-noout"])
    if ver.returncode != 0 or "verify OK" not in (ver.stdout + ver.stderr):
        return REVOCATION_UNKNOWN, f"CRL {crl.name} does not verify against the configured CA"
    text = _run(exe, ["crl", "-in", str(crl), "-noout", "-text"]).stdout
    last = _parse_openssl_time(_labelled(text, "Last Update:") or "")
    if last is None:
        return REVOCATION_UNKNOWN, f"CRL {crl.name} has no readable Last Update"
    lines = text.splitlines()
    for i, line in enumerate(lines):
        t = line.strip()
        if t.startswith("Serial Number:") and _normalize_serial(t.split(":", 1)[1]) == serial:
            date_line = next((l.strip() for l in lines[i + 1 : i + 4] if l.strip().startswith("Revocation Date:")), "")
            revoked_at = _parse_openssl_time(date_line.split(":", 1)[1]) if date_line else None
            if revoked_at is None:
                return REVOCATION_UNKNOWN, f"CRL {crl.name} lists the serial without a readable date"
            if revoked_at <= gen:
                return REVOCATION_REVOKED, f"TSA certificate revoked at {revoked_at.isoformat()}, before genTime"
            return REVOCATION_NOT_REVOKED, "revoked only after genTime"
    if last >= gen:
        return REVOCATION_NOT_REVOKED, f"CRL {crl.name} was issued at or after genTime and does not list the serial"
    return REVOCATION_UNKNOWN, f"CRL {crl.name} was issued before genTime (cannot show the state at genTime)"


def _revocation(exe: str, crl_files: Sequence[Path], ca_file: Path, gen: datetime, serial: Optional[str]) -> tuple[str, str]:
    if not crl_files:
        return REVOCATION_UNKNOWN, "no revocation data configured"
    if serial is None:
        return REVOCATION_UNKNOWN, "signer serial not found in the token"
    results = [_crl_status(exe, Path(f), ca_file, gen, serial) for f in crl_files]
    for status, detail in results:
        if status == REVOCATION_REVOKED:
            return status, detail
    for status, detail in results:
        if status == REVOCATION_NOT_REVOKED:
            return status, detail
    return REVOCATION_UNKNOWN, results[0][1]


def verify_timestamp_response(
    response_der: bytes,
    request_der: bytes,
    *,
    ca_file: str | Path,
    untrusted_file: str | Path | None = None,
    expected_policy_oid: str | None = None,
    crl_files: Sequence[str | Path] = (),
) -> TimestampResult:
    """Verify a TimeStampResp against the request, an explicitly configured CA, and optional policy and CRLs.

    The TSA certificate and chain are checked at the token's genTime (`-attime`), not at the current time.
    genTime is read from the TSA-signed TSTInfo, and the CMS signature is verified with that time, so a
    different time cannot be substituted without breaking the signature.
    """
    exe = _openssl()
    if exe is None:
        return TimestampResult(STATUS_NOT_VERIFIED, None, "openssl not available: cannot verify TSA signature")
    if not Path(ca_file).is_file():
        return TimestampResult(STATUS_NOT_VERIFIED, None, "configured CA file does not exist")
    with tempfile.TemporaryDirectory() as tmp:
        q, r, tok = Path(tmp, "req.tsq"), Path(tmp, "resp.tsr"), Path(tmp, "token.der")
        q.write_bytes(request_der)
        r.write_bytes(response_der)
        shown = _run(exe, ["ts", "-reply", "-in", str(r), "-text"]).stdout
        gen = _gen_time_from_text(shown)
        if gen is None:
            return TimestampResult(STATUS_NOT_VERIFIED, None, "verified token has no readable genTime")
        cmd = ["ts", "-verify", "-in", str(r), "-queryfile", str(q), "-CAfile", str(ca_file),
               "-attime", str(int(gen.timestamp()))]
        if untrusted_file is not None:
            cmd += ["-untrusted", str(untrusted_file)]
        ok = _run(exe, cmd)
        if ok.returncode != 0 or "Verification: OK" not in (ok.stdout + ok.stderr):
            return TimestampResult(STATUS_NOT_VERIFIED, None,
                                   "TSA response did not verify against the configured CA at its genTime")
        policy_oid = _policy_oid_from_text(shown)
        if expected_policy_oid is None:
            policy_status = POLICY_NOT_CONFIGURED
            policy_note = "no expected TSA policy configured; policy not checked"
        elif policy_oid == expected_policy_oid:
            policy_status = POLICY_MATCHED
            policy_note = f"TSA policy {policy_oid} matches the configuration"
        else:
            policy_status = POLICY_MISMATCHED
            policy_note = f"TSA policy {policy_oid} does not match the configured {expected_policy_oid}"
        _run(exe, ["ts", "-reply", "-in", str(r), "-token_out", "-out", str(tok)])
        serial = _signer_serial(exe, tok) if tok.exists() else None
        if crl_files:
            rev_status, rev_note = _revocation(exe, [Path(f) for f in crl_files], Path(ca_file), gen, serial)
        else:
            rev_status, rev_note = REVOCATION_UNKNOWN, "no revocation data configured"
    return TimestampResult(
        status=STATUS_VERIFIED,
        gen_time_utc=gen,
        reason=f"TSA token verified at genTime; {policy_note}; revocation: {rev_note}",
        policy_status=policy_status,
        revocation_status=rev_status,
        policy_oid=policy_oid,
        signer_serial=serial,
    )


def new_timestamp_request(signature_value_b64: str) -> dict:
    """Build the TimeStampReq for a signature. Returns {"nonce": int, "request_der": bytes}."""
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
    expected_policy_oid: str | None = None,
    crl_files: Sequence[str | Path] = (),
) -> TimestampResult:
    """Verify that a TSA token covers this signature's imprint and the stored nonce, under the trust config."""
    sig = base64.b64decode(signature_value_b64)
    request_der = build_timestamp_request(signature_imprint(sig), int(nonce))
    response = base64.b64decode(token_base64)
    return verify_timestamp_response(
        response,
        request_der,
        ca_file=ca_file,
        untrusted_file=untrusted_file,
        expected_policy_oid=expected_policy_oid,
        crl_files=crl_files,
    )
