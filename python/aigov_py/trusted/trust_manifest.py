"""The authenticated trust manifest for a Core start (docs/architecture/adr-trust-manifest.md).

Core installs its authorization trust only from a signed manifest, verified under a pinned trust root and accepted against the
freshness anchor in PostgreSQL. This module builds such manifests for tests and for provisioning. It holds no Core logic: Core verifies
the result with its own verifier (rust/src/trust_manifest.rs), and the Rust startup tests cover what Core refuses.

Environment that Core reads for a manifest (all required once authorization is configured):
- AIGOV_TRUST_ROOT_FILE: the public trust root (`aigov.crypto_trust.v3`, purpose `trust_manifest`).
- AIGOV_TRUST_MANIFEST_FILE: ``{"envelope": ..., "payload": ...}``.
- AIGOV_TRUST_BOOTSTRAP_VERSION and AIGOV_TRUST_BOOTSTRAP_DIGEST: the first version and its digest, from deployment configuration.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..crypto_trust import load_trust, payload_digest, public_keys, sign_envelope

SCHEMA = "aigov.trust_manifest.v1"
PURPOSE = "trust_manifest"
ROOT_ISSUER = "trust-root"
ROOT_SIGNER = "trust-root-operator"
ROOT_TENANTS = ["trust"]


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def root_document(ed25519_seed: bytes, ml_dsa_65_seed: bytes) -> dict[str, Any]:
    """The public trust root for purpose `trust_manifest`. The seeds stay with the operator."""
    ed_pub, ml_pub = public_keys(ed25519_seed, ml_dsa_65_seed)
    return {
        "schema": "aigov.crypto_trust.v3",
        "issuers": [{
            "issuer_id": ROOT_ISSUER,
            "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": ed_pub,
                "ml_dsa_65_public_key_base64": ml_pub,
                "purposes": [PURPOSE],
                "tenants": list(ROOT_TENANTS),
                "active_from_utc": "2020-01-01T00:00:00Z",
                "active_until_utc": None,
                "revoked_at_utc": None,
            }],
        }],
    }


def build_manifest(
    *,
    trust_doc: dict[str, Any],
    identity_doc: dict[str, Any],
    version: int,
    previous_digest: str | None,
    root_ed25519_seed: bytes,
    root_ml_dsa_65_seed: bytes,
    issued_at: datetime,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    """A manifest that installs ``trust_doc`` (authorization) and ``identity_doc`` (identity gateway) as version ``version``, signed under the root seeds. Returns ``envelope``, ``payload``,
    ``digest`` (the anchored digest) and ``root`` (the public root document, to write to the root file).

    The signing trust holds only the given root, so a manifest signed under another root fails verification at Core.
    """
    expires = expires_at or issued_at + timedelta(days=3650)
    payload = {
        "schema": SCHEMA,
        "version": version,
        "previous_digest": previous_digest,
        "issued_at_utc": _iso(issued_at),
        "expires_at_utc": _iso(expires),
        "trust": trust_doc,
        "identity_gateway": identity_doc,
    }
    root = root_document(root_ed25519_seed, root_ml_dsa_65_seed)
    envelope = sign_envelope(
        purpose=PURPOSE,
        issuer_id=ROOT_ISSUER,
        signer=ROOT_SIGNER,
        created_at_utc=_iso(issued_at),
        expires_at_utc=_iso(expires),
        payload=payload,
        ed25519_seed=root_ed25519_seed,
        ml_dsa_65_seed=root_ml_dsa_65_seed,
        trust=load_trust(root),
        now=issued_at,
        profile="hybrid-v1",
    )
    return {"envelope": envelope, "payload": payload, "digest": payload_digest(payload), "root": root}


def write_manifest_files(directory: Path, manifest: dict[str, Any], *, name: str = "trust-manifest.json") -> dict[str, str]:
    """Write the manifest and its root. Returns the Core environment entries for them, with the bootstrap version and digest."""
    directory.mkdir(parents=True, exist_ok=True)
    root_file = directory / "trust-root.json"
    root_file.write_text(json.dumps(manifest["root"], sort_keys=True), encoding="utf-8")
    manifest_file = directory / name
    manifest_file.write_text(
        json.dumps({"envelope": manifest["envelope"], "payload": manifest["payload"]}, sort_keys=True), encoding="utf-8"
    )
    return {
        "AIGOV_TRUST_ROOT_FILE": str(root_file),
        "AIGOV_TRUST_MANIFEST_FILE": str(manifest_file),
        "AIGOV_TRUST_BOOTSTRAP_VERSION": str(manifest["payload"]["version"]),
        "AIGOV_TRUST_BOOTSTRAP_DIGEST": manifest["digest"],
    }


def fixed_issue_time() -> datetime:
    """A fixed issue time, so a fixture's manifest digest is the same on every run. It is in the past and the manifest expires in 2036."""
    return datetime(2026, 1, 1, tzinfo=timezone.utc)


__all__ = [
    "PURPOSE",
    "SCHEMA",
    "build_manifest",
    "fixed_issue_time",
    "root_document",
    "write_manifest_files",
]
