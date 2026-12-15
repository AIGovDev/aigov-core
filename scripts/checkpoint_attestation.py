"""Verify checkpoint attestations using independently provisioned trust anchors.

Trust configuration maps (issuer, tenant) to either:
- a single hex Ed25519 public key (legacy form, from PR #537; still accepted), or
- a list of key entries, one per key:
  {"public_key_hex": "<64 hex>", "activated_at_utc": "<optional RFC 3339>",
   "revoked_at_utc": "<optional RFC 3339>"}

Key identifier (kid) = lowercase hex SHA-256 of the raw public key. It selects the verifying key.
The kid is an envelope selector, not part of the signed statement, so the signed bytes and the
existing attestations are unchanged. A signature only verifies under the key the kid names.

Rotation: add the new key entry next to the old one (overlap); remove the old entry to retire it.
Revocation: set "revoked_at_utc" on the entry. The statement carries no time, so a revoked key's
attestations are refused for live verification and reported as key_revoked_time_unverified in archival
status. No signing time is claimed.
"""
import hashlib
import json
import re
from datetime import datetime, timezone
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

STATUS_VALID = "valid"
STATUS_KEY_REVOKED = "key_revoked_time_unverified"
STATUS_INVALID = "invalid"


def canonical_statement(statement):
    fields = {"schema", "issuer", "tenant", "count", "head"}
    if not isinstance(statement, dict) or set(statement) != fields:
        raise ValueError("invalid statement fields")
    if statement["schema"] != "aigov.checkpoint.v1":
        raise ValueError("unsupported schema")
    for field in ("issuer", "tenant"):
        if not isinstance(statement[field], str) or not statement[field]:
            raise ValueError("invalid identity")
    count, head = statement["count"], statement["head"]
    if type(count) is not int or count < 0 or not isinstance(head, str):
        raise ValueError("invalid checkpoint")
    if not ((count == 0 and head == "GENESIS") or (count > 0 and re.fullmatch(r"[0-9a-f]{64}", head))):
        raise ValueError("invalid head")
    return b"AIGOV-CHECKPOINT-V1\x00" + json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def key_id_for_public_key(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(public_key).hexdigest()


def _parse_utc(value):
    text = str(value).strip()
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include an offset")
    return parsed.astimezone(timezone.utc)


def _key_entries(trust, issuer, tenant):
    """Return [(kid, public_key_bytes, revoked: bool)] for (issuer, tenant). Raises ValueError on bad config."""
    value = trust[(issuer, tenant)]
    if isinstance(value, str):
        pk = bytes.fromhex(value)
        return [(key_id_for_public_key(pk), pk, False)]
    if not isinstance(value, list) or not value:
        raise ValueError("trust entry must be a hex key or a non-empty list of key entries")
    out = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ValueError("key entry must be an object")
        pk = bytes.fromhex(entry["public_key_hex"])
        if entry.get("activated_at_utc"):
            _parse_utc(entry["activated_at_utc"])
        revoked_at = entry.get("revoked_at_utc")
        if revoked_at:
            _parse_utc(revoked_at)
        out.append((key_id_for_public_key(pk), pk, bool(revoked_at)))
    return out


def attestation_status(statement, signature_hex, trust, *, expected_issuer, expected_tenant, minimum_count, kid=None):
    """Return "valid", "key_revoked_time_unverified", or "invalid". Never returns "valid" for a revoked key."""
    try:
        message = canonical_statement(statement)
        if statement["issuer"] != expected_issuer or statement["tenant"] != expected_tenant:
            return STATUS_INVALID
        if type(minimum_count) is not int or minimum_count < 0 or statement["count"] < minimum_count:
            return STATUS_INVALID
        entries = _key_entries(trust, expected_issuer, expected_tenant)
        if kid is None:
            # Without a kid only an unambiguous single key may be used. Keys are never tried in turn.
            if len(entries) != 1:
                return STATUS_INVALID
            selected = entries[0]
        else:
            matches = [e for e in entries if e[0] == str(kid).strip().lower()]
            if len(matches) != 1:
                return STATUS_INVALID
            selected = matches[0]
        _kid, pk, revoked = selected
        VerifyKey(pk).verify(message, bytes.fromhex(signature_hex))
        return STATUS_KEY_REVOKED if revoked else STATUS_VALID
    except (ValueError, TypeError, KeyError, BadSignatureError):
        return STATUS_INVALID


def verify_attestation(statement, signature_hex, trust, *, expected_issuer, expected_tenant, minimum_count, kid=None):
    """Live verification: True only for a valid signature by a trusted, non-revoked key."""
    return attestation_status(
        statement, signature_hex, trust,
        expected_issuer=expected_issuer, expected_tenant=expected_tenant,
        minimum_count=minimum_count, kid=kid,
    ) == STATUS_VALID


def verify_attested_ledger(stream, statement, signature_hex, trust, *, expected_issuer, expected_tenant, previous_count=0, previous_head="GENESIS", kid=None):
    """Verify signature, full chain and continuity with an external prior anchor."""
    from verify_offline_checkpoint import DEFAULT_MAX_LINE_BYTES, verify
    if not verify_attestation(statement, signature_hex, trust,
                              expected_issuer=expected_issuer,
                              expected_tenant=expected_tenant,
                              minimum_count=previous_count,
                              kid=kid):
        raise ValueError("untrusted attestation")
    if previous_count == 0 and previous_head != "GENESIS":
        raise ValueError("invalid prior anchor")
    def checked_lines():
        head = "GENESIS"
        index = 0
        while True:
            line = stream.readline(DEFAULT_MAX_LINE_BYTES + 1)
            if not line:
                break
            index += 1
            event = json.loads(line)["event_json"]
            head = hashlib.sha256((head + "\n" + event).encode("utf-8")).hexdigest()
            if index == previous_count and head != previous_head:
                raise ValueError("checkpoint fork")
            yield line
    return verify(checked_lines(), statement["count"], statement["head"])
