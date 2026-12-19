"""Detached Ed25519 and ML-DSA-65 signatures for audit exports.

Verification always requires both signatures and an independently provisioned
trust record. This module requires the optional `pqc` dependency.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from aigov_py.audit_export_signing import (
    document_digest_sha256,
    validate_signed_audit_export_integrity,
)
from aigov_py.canonical_json import canonical_bytes

SCHEMA = "aigov.hybrid-audit-export.v1"
DOMAIN = b"AIGOV-HYBRID-AUDIT-EXPORT-V1\0"
TRUST_FIELDS = frozenset(
    {
        "issuer_id",
        "ed25519_public_key_base64",
        "ml_dsa_65_public_key_base64",
        "active_from_utc",
        "active_until_utc",
        "revoked",
    }
)
META_FIELDS = frozenset(
    {
        "schema",
        "issuer_id",
        "signer",
        "created_at_utc",
        "expires_at_utc",
        "document_sha256",
        "ed25519_kid",
        "ml_dsa_65_kid",
    }
)
SIGNATURE_FIELDS = META_FIELDS | {
    "ed25519_signature_base64",
    "ml_dsa_65_signature_base64",
}


def _label(value: Any) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,256}", value):
        raise ValueError("identifiers must be nonempty printable ASCII without spaces")


# ASCII digits only. `\d` would also match Unicode decimal digits, which the Rust
# verifier refuses (chrono parses ASCII only), so such records could not interoperate.
_CANONICAL_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
)


def _time(value: Any) -> datetime:
    if not isinstance(value, str) or not _CANONICAL_TIMESTAMP.fullmatch(value):
        raise ValueError("timestamp must be canonical UTC with whole seconds")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ValueError("invalid timestamp") from exc


def _decode(value: Any, length: int) -> bytes:
    if not isinstance(value, str):
        raise ValueError("invalid base64")  # noqa: TRY004 - malformed wire input
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid base64") from exc
    if len(data) != length or base64.b64encode(data).decode("ascii") != value:
        raise ValueError("invalid key or signature length or encoding")
    return data


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _kid(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def _trust(trust: dict[str, Any], now: datetime) -> tuple[bytes, bytes]:
    if not isinstance(trust, dict) or set(trust) != TRUST_FIELDS:
        raise ValueError("invalid hybrid trust record")
    if now.tzinfo is None:
        raise ValueError("verification time must be timezone aware")
    _label(trust["issuer_id"])
    if trust["revoked"] is not False:
        raise ValueError("hybrid key pair is revoked or revocation status is invalid")
    if now < _time(trust["active_from_utc"]):
        raise ValueError("hybrid key pair is not active")
    if trust["active_until_utc"] is not None and now >= _time(
        trust["active_until_utc"]
    ):
        raise ValueError("hybrid key pair has expired")
    return (
        _decode(trust["ed25519_public_key_base64"], 32),
        _decode(trust["ml_dsa_65_public_key_base64"], 1952),
    )


def _message(record: dict[str, Any]) -> bytes:
    return DOMAIN + canonical_bytes({k: record[k] for k in META_FIELDS})


def public_keys(ed_seed: bytes, ml_seed: bytes) -> tuple[str, str]:
    """Derive raw public keys from independent 32-byte seeds."""
    ed = SigningKey(ed_seed).verify_key
    ml = MLDSA65PrivateKey.from_seed_bytes(ml_seed).public_key()
    return _b64(bytes(ed)), _b64(ml.public_bytes_raw())


def sign_hybrid_export(
    export: dict[str, Any],
    trust: dict[str, Any],
    signer: str,
    created_at_utc: str,
    expires_at_utc: str | None,
    ed_seed: bytes,
    ml_seed: bytes,
    now: datetime,
) -> dict[str, Any]:
    validate_signed_audit_export_integrity(export)
    _label(signer)
    _time(created_at_utc)
    ed_pub, ml_pub = _trust(trust, now)
    if public_keys(ed_seed, ml_seed) != (_b64(ed_pub), _b64(ml_pub)):
        raise ValueError("signing keys do not match trusted pair")
    record = {
        "schema": SCHEMA,
        "issuer_id": trust["issuer_id"],
        "signer": signer,
        "created_at_utc": created_at_utc,
        "expires_at_utc": expires_at_utc,
        "document_sha256": document_digest_sha256(export),
        "ed25519_kid": _kid(ed_pub),
        "ml_dsa_65_kid": _kid(ml_pub),
    }
    message = _message(record)
    record["ed25519_signature_base64"] = _b64(ed25519_sign(ed_seed, message))
    record["ml_dsa_65_signature_base64"] = _b64(ml_dsa_65_sign(ml_seed, message))
    verify_hybrid_export(export, record, trust, now)
    return record


# Primitive operations. Shared with aigov_py.crypto_trust so that no other module calls the
# Ed25519 or ML-DSA-65 implementations directly. The failure messages are part of the
# contract: tests assert them to show the cryptographic step (not schema validation) refused.


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Ed25519 signature (64 bytes) over `message` with a 32-byte seed."""
    return SigningKey(seed).sign(message).signature


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Strict Ed25519 verification (libsodium). Raises ValueError with the slot message on failure."""
    try:
        VerifyKey(public_key).verify(message, signature)
    except BadSignatureError as exc:
        raise ValueError("Ed25519 verification failed") from exc


def ml_dsa_65_sign(seed: bytes, message: bytes) -> bytes:
    """ML-DSA-65 signature (3309 bytes) over `message` with a 32-byte seed (FIPS 204)."""
    return MLDSA65PrivateKey.from_seed_bytes(seed).sign(message)


def ml_dsa_65_verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """ML-DSA-65 verification. Raises ValueError with the slot message on failure."""
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature as exc:
        raise ValueError("ML-DSA-65 verification failed") from exc


def verify_hybrid_export(
    export: dict[str, Any],
    record: dict[str, Any],
    trust: dict[str, Any],
    now: datetime,
) -> None:
    """Verify both signatures against the caller's current trust configuration."""
    validate_signed_audit_export_integrity(export)
    ed_pub, ml_pub = _trust(trust, now)
    if not isinstance(record, dict) or set(record) != SIGNATURE_FIELDS:
        raise ValueError("invalid hybrid signature record")
    if record["schema"] != SCHEMA or record["issuer_id"] != trust["issuer_id"]:
        raise ValueError("hybrid schema or issuer mismatch")
    _label(record["signer"])
    created = _time(record["created_at_utc"])
    if created > now:
        raise ValueError("signature creation time is in the future")
    if record["expires_at_utc"] is not None:
        expires = _time(record["expires_at_utc"])
        if expires <= now or expires <= created:
            raise ValueError("hybrid signature expired or invalid window")
    if (
        record["document_sha256"] != document_digest_sha256(export)
        or record["ed25519_kid"] != _kid(ed_pub)
        or record["ml_dsa_65_kid"] != _kid(ml_pub)
    ):
        raise ValueError("hybrid document or key identifier mismatch")
    message = _message(record)
    # Same messages as the Rust verifier, so a failure names the slot that did not verify.
    ed25519_verify(ed_pub, message, _decode(record["ed25519_signature_base64"], 64))
    ml_dsa_65_verify(
        ml_pub, message, _decode(record["ml_dsa_65_signature_base64"], 3309)
    )


def _read_seed(path: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "r", encoding="ascii") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and info.st_mode & 0o077
        ):
            raise ValueError("seed must be a regular file readable only by its owner")
        seed = f.read(130).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", seed):
        raise ValueError("seed must contain exactly 64 hex characters")
    return bytes.fromhex(seed)


def _main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    for arg in ("issuer", "active_from", "ed_seed_file", "ml_seed_file", "trust_file"):
        keygen.add_argument(arg)
    sign = sub.add_parser("sign")
    for arg in (
        "export",
        "trust",
        "signer",
        "created",
        "expires",
        "ed_seed_file",
        "ml_seed_file",
        "output",
    ):
        sign.add_argument(arg)
    verify = sub.add_parser("verify")
    for arg in ("export", "signature", "trust"):
        verify.add_argument(arg)
    args = parser.parse_args()
    now = datetime.now(UTC)
    if args.command == "keygen":
        _label(args.issuer)
        _time(args.active_from)
        ed, ml = os.urandom(32), os.urandom(32)
        ed_pub, ml_pub = public_keys(ed, ml)
        for path, data in (
            (args.ed_seed_file, ed.hex()),
            (args.ml_seed_file, ml.hex()),
        ):
            with os.fdopen(
                os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
            ) as f:
                f.write(data + "\n")
        trust = {
            "issuer_id": args.issuer,
            "ed25519_public_key_base64": ed_pub,
            "ml_dsa_65_public_key_base64": ml_pub,
            "active_from_utc": args.active_from,
            "active_until_utc": None,
            "revoked": False,
        }
        with open(args.trust_file, "x", encoding="utf-8") as f:
            json.dump(trust, f, indent=2)
            f.write("\n")
    else:
        export = json.loads(Path(args.export).read_text(encoding="utf-8"))
        trust = json.loads(Path(args.trust).read_text(encoding="utf-8"))
        if args.command == "sign":
            record = sign_hybrid_export(
                export,
                trust,
                args.signer,
                args.created,
                None if args.expires == "-" else args.expires,
                _read_seed(args.ed_seed_file),
                _read_seed(args.ml_seed_file),
                now,
            )
            with open(args.output, "x", encoding="utf-8") as f:
                json.dump(record, f, indent=2)
                f.write("\n")
        else:
            record = json.loads(Path(args.signature).read_text(encoding="utf-8"))
            verify_hybrid_export(export, record, trust, now)
            print("Both hybrid signatures verified")


if __name__ == "__main__":
    _main()
