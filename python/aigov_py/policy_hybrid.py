"""Hybrid-v1 governance policy bundles (reference, Python).

A bundle's hybrid record carries a trust-layer envelope (`aigov.signed.v2`, purpose `policy_bundle`). The envelope's
payload is the bundle exactly as stored on disk, without its `signatures`; its policy-bundle digest is the SHA-256 of
that canonical payload. Verification is the same as the Rust runtime (`rust/src/policy_signing.rs`,
`verify_hybrid_policy`): the trust layer checks both signatures and judges key validity at the verifier's clock.

`add_hybrid_record` is the explicit migration step: it appends a hybrid record to an existing bundle. It never removes
or edits classical records, and it never makes a classical bundle count under the hybrid-v1 profile by itself.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from aigov_py import crypto_trust as ct

POLICY_PURPOSE = "policy_bundle"
HYBRID_KIND = "hybrid-v1"


def payload_of(bundle: dict[str, Any]) -> dict[str, Any]:
    """The bundle as signed: every field except `signatures`."""
    return {k: v for k, v in bundle.items() if k != "signatures"}


def bundle_digest(bundle: dict[str, Any]) -> str:
    return ct.payload_digest(payload_of(bundle))


def add_hybrid_record(
    bundle: dict[str, Any],
    *,
    trust: ct.TrustStore,
    ed25519_seed: bytes,
    ml_dsa_65_seed: bytes,
    signer: str,
    created_at_utc: str,
    now: datetime,
    expires_at_utc: str | None = None,
) -> dict[str, Any]:
    """Return a copy of `bundle` with one hybrid record appended. The trust layer signs it; no other key is used.

    The envelope is verified before it is returned. Refusal raises `CryptoTrustError` (no record is written).
    """
    issuer_id = bundle["issuer"]["issuer_id"].strip()
    payload = payload_of(bundle)
    digest = ct.payload_digest(payload)
    envelope = ct.sign_envelope(
        purpose=POLICY_PURPOSE,
        issuer_id=issuer_id,
        signer=signer,
        created_at_utc=created_at_utc,
        expires_at_utc=expires_at_utc,
        payload=payload,
        ed25519_seed=ed25519_seed,
        ml_dsa_65_seed=ml_dsa_65_seed,
        trust=trust,
        now=now,
        profile=HYBRID_KIND,
        policy_bundle_digest=digest,
    )
    record: dict[str, Any] = {
        "kind": HYBRID_KIND,
        "signer": signer,
        "created_at_utc": created_at_utc,
        "payload_digest_sha256": digest,
        "envelope": envelope,
    }
    if expires_at_utc is not None:
        record["expires_at_utc"] = expires_at_utc
    out = dict(bundle)
    out["signatures"] = [*bundle.get("signatures", []), record]
    scope = tenant_scope_error(out, trust=trust)
    if scope is not None:
        # Fail closed at migration time: never write a record the verifier will refuse.
        raise ct.CryptoTrustError(ct.Reason.NO_KEY_FOR_PURPOSE, scope)
    return out


def verify_hybrid_policy(
    bundle: dict[str, Any], *, trust: ct.TrustStore, now: datetime
) -> ct.Reason:
    """Mirror of the Rust `verify_hybrid_policy`. Returns `Reason.OK` only when one hybrid record verifies."""
    payload = payload_of(bundle)
    digest = ct.payload_digest(payload)
    issuer_id = bundle["issuer"]["issuer_id"].strip()
    last = ct.Reason.SIGNATURE_MISSING
    for record in bundle.get("signatures", []):
        if record.get("kind") != HYBRID_KIND:
            continue  # classical records never count under the hybrid-v1 profile
        envelope = record.get("envelope")
        if not isinstance(envelope, dict):
            continue
        if str(record.get("payload_digest_sha256", "")).lower() != digest:
            continue
        if envelope.get("issuer_id") != issuer_id or envelope.get(
            "signer"
        ) != record.get("signer"):
            continue
        if envelope.get("purpose") != POLICY_PURPOSE:
            continue
        verdict = ct.verify_envelope(
            envelope,
            payload=payload,
            trust=trust,
            now=now,
            allowed_profiles=(HYBRID_KIND,),
            policy_bundle_digest=digest,
            key_time=now,
        )
        if verdict.ok:
            key = ct.key_for_envelope(trust, envelope)
            scope = (
                "hybrid-v1 envelope names no registered key"
                if key is None
                else ct.key_covers_tenants(key, _selector_tenants(bundle))
            )
            if scope is None:
                return ct.Reason.OK
            # A tenant-scope refusal has no envelope reason; it is reported as "no key covers this bundle".
            # `tenant_scope_error` gives the message. Accept/refuse matches the Rust verifier.
            last = ct.Reason.NO_KEY_FOR_PURPOSE
            continue
        last = verdict.reason
    return last


def _selector_tenants(bundle: dict[str, Any]) -> list[str]:
    selectors = bundle.get("selectors") or {}
    tenants = selectors.get("tenants") or []
    return [t for t in tenants if isinstance(t, str)]


def tenant_scope_error(bundle: dict[str, Any], *, trust: ct.TrustStore) -> str | None:
    """The tenant-scope refusal for the bundle's hybrid records, or None when some record is covered (mirrors Rust)."""
    payload = payload_of(bundle)
    digest = ct.payload_digest(payload)
    issuer_id = bundle["issuer"]["issuer_id"].strip()
    last: str | None = "no hybrid-v1 record"
    for record in bundle.get("signatures", []):
        if record.get("kind") != HYBRID_KIND or not isinstance(
            record.get("envelope"), dict
        ):
            continue
        if str(record.get("payload_digest_sha256", "")).lower() != digest:
            continue
        envelope = record["envelope"]
        if envelope.get("issuer_id") != issuer_id:
            continue
        key = ct.key_for_envelope(trust, envelope)
        if key is None:
            last = "hybrid-v1 envelope names no registered key"
            continue
        scope = ct.key_covers_tenants(key, _selector_tenants(bundle))
        if scope is None:
            return None
        last = scope
    return last
