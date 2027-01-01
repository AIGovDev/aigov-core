"""Per-run identities, keys, and Core configuration for trusted execution (hybrid contract).

Every credential is generated for one run and kept outside the repository. Nothing here is a production key. A deployment issues its
own keys from its secret manager and passes them to Core and to the actors by its own means.

Keys, and who holds them (Decision A: separation of identity, approval, authorization and execution):

- one API key per principal (agent, each approver, executor). Each key maps to one principal and one role in Core.
- the policy-bundle signing key. Core holds it, and signs the policy with it.
- the authorization signing keys (hybrid Ed25519 + ML-DSA-65), one per purpose: execution_authorization, authorization_revocation,
  approval_revocation. Core holds the seed file (mode 0600). Its public half is in the trust document, which the executor is given.
- the approver signing keys (hybrid, purpose human_approval). Each approver's key is held by that approver's approval channel. It is
  returned in ``secrets`` for that channel only.
- the identity gateway key (Ed25519). The gateway holds it. Core trusts its public half. It is returned in ``secrets`` for the gateway
  fixture only.

``state`` (read by the agent, the executor and the SDK) contains no signing seed and no gateway secret. ``env`` is for Core only.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from ..crypto_trust import public_keys
from .policy import generate_signing_keys, trust_store_json, write_signed_policy
from .trust_manifest import build_manifest, write_manifest_files

AUTH_PURPOSES = ("execution_authorization", "authorization_revocation", "approval_revocation")
GATEWAY_ISSUER = "identity-gateway"
GATEWAY_KEY_ID = "gw-1"
GATEWAY_AUDIENCE = "aigov-core"


def approver_principal(tenant: str, name: str) -> str:
    """The principal Core records for an approver. Core compares the allowlist with it in lowercase."""
    return f"approver:{tenant}:{name}"


def _key() -> str:
    return "aigov-key-" + secrets.token_urlsafe(24)


def _seed() -> bytes:
    return secrets.token_bytes(32)


def _hybrid_key(issuer: str, purpose: str, tenant: str, ed: bytes, ml: bytes, active_from: str) -> dict[str, Any]:
    ed_pub, ml_pub = public_keys(ed, ml)
    return {
        "issuer_id": issuer,
        "keys": [{
            "profile": "hybrid-v1",
            "ed25519_public_key_base64": ed_pub,
            "ml_dsa_65_public_key_base64": ml_pub,
            "purposes": [purpose],
            "tenants": [tenant],
            "active_from_utc": active_from,
            "active_until_utc": None,
            "revoked_at_utc": None,
        }],
    }


def provision(
    state_dir: Path,
    *,
    tenant: str,
    approvers: Mapping[str, str],
    agent_identity: str,
    executor_identity: str,
    policy_document: dict[str, Any],
    policy_issuer_id: str,
    policy_signer: str,
    policy_created_at_utc: str,
    policy_expires_at_utc: str,
    auth_ttl_seconds: int = 60,
    executor_audience: str | None = None,
    active_from_utc: str = "2020-01-01T00:00:00Z",
) -> dict[str, Any]:
    """Create keys and configuration for one Core. Returns ``{"env", "state", "secrets"}``.

    ``env`` is what Core needs in its environment. ``state`` is what the agent and the executor need: the keys, the principals, the
    executor audience, and the public trust document. ``secrets`` holds the approver signing keys and the gateway seed, which go to
    their own holders only.
    """
    audience = executor_identity if executor_audience is None else executor_audience
    if not 1 <= auth_ttl_seconds <= 3600:
        raise ValueError("auth_ttl_seconds must be between 1 and 3600")
    if agent_identity == executor_identity or agent_identity in approvers.values():
        raise ValueError("agent, executor, and approver identities must all be different")

    keys: dict[str, str] = {"agent": _key()}
    for name in approvers:
        keys[name] = _key()
    keys["executor"] = _key()

    seed_b64, policy_pub = generate_signing_keys()
    policy_dir = state_dir / "policies"
    write_signed_policy(
        policy_dir,
        seed_b64,
        policy_document,
        issuer_id=policy_issuer_id,
        signer=policy_signer,
        created_at_utc=policy_created_at_utc,
        expires_at_utc=policy_expires_at_utc,
    )

    # Core's authorization keys: one hybrid key per purpose. The seed file holds the seeds in the order of AUTH_PURPOSES.
    auth_dir = state_dir / "authorization"
    auth_dir.mkdir(parents=True, exist_ok=True)
    seed_lines: list[str] = []
    issuers: list[dict[str, Any]] = []
    for purpose in AUTH_PURPOSES:
        ed, ml = _seed(), _seed()
        seed_lines += [ed.hex(), ml.hex()]
        issuers.append(_hybrid_key(f"core-authorization/{purpose}", purpose, tenant, ed, ml, active_from_utc))
    seed_file = auth_dir / "core.seeds"
    _write_private(seed_file, "\n".join(seed_lines) + "\n")

    # Approver keys (purpose human_approval), one per approver, each under its own issuer.
    approver_secrets: dict[str, dict[str, str]] = {}
    bindings: list[dict[str, Any]] = []
    principals_for: dict[str, str] = {}
    for name, identity in approvers.items():
        ed, ml = _seed(), _seed()
        issuer = f"approvals-{tenant}-{name}"
        issuers.append(_hybrid_key(issuer, "human_approval", tenant, ed, ml, active_from_utc))
        approver_secrets[name] = {"ed25519_seed_hex": ed.hex(), "ml_dsa_65_seed_hex": ml.hex(), "signer_issuer_id": issuer}
        principal = approver_principal(tenant, name)
        principals_for[name] = principal
        bindings.append({"issuer": GATEWAY_ISSUER, "subject": identity, "tenant": tenant, "principal": principal,
                         "signer_issuer_id": issuer})

    # The authorization trust is installed only by a signed manifest, under a per-run trust root whose seed the operator holds. Core
    # anchors the manifest in the deployment database at startup; the root's seed is returned in ``secrets`` for the operator only.
    trust_doc = {"schema": "aigov.crypto_trust.v3", "issuers": issuers}
    root_ed, root_ml = _seed(), _seed()
    manifest = build_manifest(
        trust_doc=trust_doc,
        version=1,
        previous_digest=None,
        root_ed25519_seed=root_ed,
        root_ml_dsa_65_seed=root_ml,
        issued_at=datetime.now(timezone.utc),
    )
    manifest_env = write_manifest_files(auth_dir, manifest)

    # The identity gateway: its key is trusted by Core; its seed is returned in secrets only.
    gateway_seed = _seed()
    gateway_pub = base64.b64encode(bytes(SigningKey(gateway_seed).verify_key)).decode("ascii")
    identity_doc = {"schema": "aigov.identity_gateway_trust.v1", "keys": [{
        "key_id": GATEWAY_KEY_ID, "issuer": GATEWAY_ISSUER, "ed25519_public_key_base64": gateway_pub,
        "tenants": [tenant], "active_from_utc": active_from_utc, "active_until_utc": None, "revoked_at_utc": None,
    }]}
    identity_file = auth_dir / "identity-gateway-trust.json"
    identity_file.write_text(json.dumps(identity_doc, sort_keys=True), encoding="utf-8")

    principals: dict[str, Any] = {
        keys["agent"]: {"principal": agent_identity, "identity": agent_identity, "role": "agent", "tenant": tenant},
    }
    for name, identity in approvers.items():
        principals[keys[name]] = {"principal": principals_for[name], "identity": identity, "role": "approver", "tenant": tenant}
    principals[keys["executor"]] = {"principal": executor_identity, "identity": executor_identity, "role": "executor",
                                    "tenant": tenant}
    env = {
        "AIGOV_ENVIRONMENT": "staging",
        "AIGOV_POLICY_DIR": str(policy_dir),
        "AIGOV_POLICY_BUNDLE_FILE": str(policy_dir / "policy.bundle.staging.json"),
        "AIGOV_POLICY_TRUST_ED25519_JSON": trust_store_json(policy_issuer_id, policy_pub),
        "AIGOV_API_KEYS": ",".join(keys.values()),
        "AIGOV_API_KEYS_JSON": json.dumps({k: tenant for k in keys.values()}),
        "AIGOV_PRINCIPALS_JSON": json.dumps(principals),
        "AIGOV_AUTHORIZATION_SEED_FILE": str(seed_file),
        **manifest_env,
        "AIGOV_IDENTITY_GATEWAY_TRUST_FILE": str(identity_file),
        "AIGOV_HUMAN_BINDINGS_JSON": json.dumps(bindings),
        "AIGOV_EXECUTOR_AUDIENCE": audience,
        "AIGOV_AUTHORIZATION_TTL_SECONDS": str(auth_ttl_seconds),
        "AIGOV_AUTO_MIGRATE": "true",
        # The operator declares the durability of the ledger. This run's database is a single node with no standby, so it is
        # declared as such. A deployment declares its own topology (a synchronous standby, for example); Core refuses approvals
        # when the declaration is missing.
        "AIGOV_DB_DURABILITY": "single_node",
        # A promotion's authorization and approval are consumed atomically with the append only on the PostgreSQL ledger. Core refuses
        # the commit on any other ledger (HYBRID_REQUIRES_POSTGRES), so the trusted Core always runs on PostgreSQL.
        "AIGOV_LEDGER_BACKEND": "postgres",
    }
    state = {
        "tenant": tenant,
        "keys": keys,
        "agent_principal": agent_identity,
        "executor_principal": executor_identity,
        "approver_identities": dict(approvers),
        "approver_principals": principals_for,
        "executor_audience": audience,
        "authorization_trust": trust_doc,
        "gateway": {"issuer": GATEWAY_ISSUER, "key_id": GATEWAY_KEY_ID, "audience": GATEWAY_AUDIENCE},
    }
    secret_material = {
        "approvers": approver_secrets,
        "gateway_ed25519_seed_hex": gateway_seed.hex(),
        # The operator's trust-root seed: it signs trust manifests, and Core never holds it.
        "trust_root_ed25519_seed_hex": root_ed.hex(),
        "trust_root_ml_dsa_65_seed_hex": root_ml.hex(),
    }
    return {"env": env, "state": state, "secrets": secret_material}


def _write_private(path: Path, text: str) -> None:
    """Write a file readable by its owner only, created that way (no window with the default mode)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def load_state(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
