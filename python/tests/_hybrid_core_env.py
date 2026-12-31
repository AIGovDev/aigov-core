"""Hybrid authorization material for a Core that a test starts. Test-only fixed seeds, never used outside tests.

Core reads three files for hybrid authorizations: the seed file (six hex lines: Ed25519 and ML-DSA-65 seeds of the three purposes, in
the order of AUTH_PURPOSES) and the trust file that names the matching public keys. Core refuses to start on the retired Ed25519
variables, so a test that starts Core uses this helper instead.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from aigov_py.crypto_trust import public_keys
from aigov_py.trusted.provision import AUTH_PURPOSES

_SEEDS = {purpose: (bytes([0x90 + i]) * 32, bytes([0xA0 + i]) * 32) for i, purpose in enumerate(AUTH_PURPOSES)}


def write_material(directory: Path, tenants: list[str]) -> dict[str, str]:
    """Write the seed file (owner-only) and the trust file for ``tenants``. Returns the Core environment for them."""
    directory.mkdir(parents=True, exist_ok=True)
    seed_lines: list[str] = []
    issuers = []
    for purpose in AUTH_PURPOSES:
        ed, ml = _SEEDS[purpose]
        seed_lines += [ed.hex(), ml.hex()]
        ed_pub, ml_pub = public_keys(ed, ml)
        issuers.append({
            "issuer_id": f"core-authorization/{purpose}",
            "keys": [{
                "profile": "hybrid-v1",
                "ed25519_public_key_base64": ed_pub,
                "ml_dsa_65_public_key_base64": ml_pub,
                "purposes": [purpose],
                "tenants": list(tenants),
                "active_from_utc": "2020-01-01T00:00:00Z",
                "active_until_utc": None,
                "revoked_at_utc": None,
            }],
        })
    seed_file = directory / "core.seeds"
    fd = os.open(seed_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(seed_lines) + "\n")
    trust_file = directory / "authorization-trust.json"
    trust_file.write_text(json.dumps({"schema": "aigov.crypto_trust.v3", "issuers": issuers}, sort_keys=True), encoding="utf-8")
    # The identity gateway trust is required once the approval authority is configured. No gateway key is trusted here: these tests
    # do not approve through a gateway, so no assertion can verify.
    gateway_file = directory / "identity-gateway-trust.json"
    gateway_file.write_text(json.dumps({"schema": "aigov.identity_gateway_trust.v1", "keys": []}), encoding="utf-8")
    return {
        "AIGOV_AUTHORIZATION_SEED_FILE": str(seed_file),
        "AIGOV_AUTHORIZATION_TRUST_FILE": str(trust_file),
        "AIGOV_IDENTITY_GATEWAY_TRUST_FILE": str(gateway_file),
        # No human is bound to a principal: no gateway-attested approval can be registered through this Core.
        "AIGOV_HUMAN_BINDINGS_JSON": "[]",
        "AIGOV_AUTHORIZATION_TTL_SECONDS": "60",
    }
