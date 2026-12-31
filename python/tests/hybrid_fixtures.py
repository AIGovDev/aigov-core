"""Real hybrid artifacts for the trusted executor's tests: an approval and an authorization, signed with the reference signer under a
trust document that names the purposes and the tenant. Nothing here mocks a signature: every bundle verifies (or is refused) by the
reference verifier. Test material only; the seeds are fixed test seeds and are not used anywhere else.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Any

from aigov_py import authorization_hybrid as ah
from aigov_py.crypto_trust import load_trust, public_keys, sign_envelope

TENANT = "tenant-exec"
EXECUTOR = "executor:exec-tenant"
ISSUER = "core-hybrid-test"
APPROVER = "approver:tenant-exec:human-1"
APPROVER_ISSUER = "approvals-tenant-exec"

_SEEDS = {
    "execution_authorization": (bytes([0xa1]) * 32, bytes([0xa2]) * 32),
    "human_approval": (bytes([0xb1]) * 32, bytes([0xb2]) * 32),
}


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def trust_document(now: datetime, *, execution_keys: list | None = None) -> dict[str, Any]:
    """A trust store with hybrid keys for this tenant, valid from well before ``now``.

    ``execution_keys`` lists the execution-authorization keys, each ``{"seeds": (ed25519, ml_dsa_65), "revoked_at": datetime|None}``.
    By default there is one, the fixed test key. The approval key is always the fixed test key.
    """
    keys_spec = execution_keys or [{"seeds": _SEEDS["execution_authorization"], "revoked_at": None}]
    exec_keys = []
    for spec in keys_spec:
        ed, ml = spec["seeds"]
        ed_pub, ml_pub = public_keys(ed, ml)
        revoked = spec.get("revoked_at")
        exec_keys.append({
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": ed_pub,
            "ml_dsa_65_public_key_base64": ml_pub,
            "purposes": ["execution_authorization"],
            "tenants": [TENANT],
            "active_from_utc": _iso(now - timedelta(days=30)),
            "active_until_utc": None,
            "revoked_at_utc": None if revoked is None else _iso(revoked),
        })
    ed, ml = _SEEDS["human_approval"]
    ed_pub, ml_pub = public_keys(ed, ml)
    approval_key = {
        "profile": "hybrid-v1",
        "ed25519_public_key_base64": ed_pub,
        "ml_dsa_65_public_key_base64": ml_pub,
        "purposes": ["human_approval"],
        "tenants": [TENANT],
        "active_from_utc": _iso(now - timedelta(days=30)),
        "active_until_utc": None,
        "revoked_at_utc": None,
    }
    issuers = [
        {"issuer_id": ISSUER, "keys": exec_keys},
        {"issuer_id": APPROVER_ISSUER, "keys": [approval_key]},
    ]
    return {"schema": "aigov.crypto_trust.v3", "issuers": issuers}


def make_bundle(
    *,
    now: datetime,
    run_id: str,
    tool: str,
    arguments: dict[str, Any],
    audience: str = EXECUTOR,
    authorization_id: str = "auth-1",
    approval_id: str = "ha_req_1",
    valid_for: timedelta = timedelta(minutes=10),
    tenant: str = TENANT,
    execution_keys: list | None = None,
    signing_index: int = 0,
) -> dict[str, Any]:
    """A signed {envelope, payload, approval} bundle for one operation, as Core issues it (the reference builders).

    ``execution_keys`` and ``signing_index`` choose the trust store and which of its execution keys signs the authorization.
    """
    from aigov_py.trusted.hybrid import operation_binding

    doc = trust_document(now, execution_keys=execution_keys)
    # The signer's trust is the key's standing before any revocation: a revocation is a fact the verifier applies later, so a
    # key that is revoked afterwards can still have signed an authorization that a leaked key would produce.
    signing_doc = trust_document(now, execution_keys=[
        {"seeds": spec["seeds"], "revoked_at": None} for spec in (execution_keys or [{"seeds": _SEEDS["execution_authorization"]}])
    ])
    trust = load_trust(signing_doc)
    exec_seeds = (execution_keys or [{"seeds": _SEEDS["execution_authorization"]}])[signing_index]["seeds"]
    binding = operation_binding(tool, arguments)
    approval_payload = ah.build_approval(
        approval_id, tenant, APPROVER, tool, binding,
        _iso(now - timedelta(minutes=5)), _iso(now + valid_for + timedelta(minutes=5)),
    )
    ed, ml = _SEEDS["human_approval"]
    approval_env = sign_envelope(
        purpose="human_approval", issuer_id=APPROVER_ISSUER, signer=APPROVER,
        created_at_utc=_iso(now - timedelta(minutes=5)), expires_at_utc=_iso(now + valid_for + timedelta(minutes=5)),
        payload=approval_payload, ed25519_seed=ed, ml_dsa_65_seed=ml, trust=trust, now=now,
    )
    auth_payload = ah.build_authorization(
        authorization_id, tenant, run_id, tool, binding, audience, approval_id,
        _iso(now - timedelta(seconds=10)), _iso(now + valid_for),
    )
    ed, ml = exec_seeds
    auth_env = sign_envelope(
        purpose="execution_authorization", issuer_id=ISSUER, signer="core",
        created_at_utc=_iso(now - timedelta(seconds=10)), expires_at_utc=_iso(now + valid_for),
        payload=auth_payload, ed25519_seed=ed, ml_dsa_65_seed=ml, trust=trust, now=now,
    )
    return {
        "envelope": auth_env,
        "payload": auth_payload,
        "approval": {"envelope": approval_env, "payload": approval_payload},
        "_trust": doc,
    }


def strip_trust(bundle: dict[str, Any]) -> dict[str, Any]:
    """The bundle as an executor receives it: the trust document is the executor's own configuration, not part of the bundle."""
    return {k: v for k, v in bundle.items() if k != "_trust"}


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
