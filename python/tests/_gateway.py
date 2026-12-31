"""A test stand-in for the identity gateway. Test material only.

The gateway is the service that authenticates a human and asserts that human's identity to Core for one operation. It holds the gateway
key. No SDK, agent, adapter or executor holds that key; in these tests only this fixture does, and it is passed to the approval channel
the way a deployment passes its gateway client.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta
from typing import Any

from nacl.signing import SigningKey

from aigov_py.canonical_json import canonical_bytes
from aigov_py.identity_assertion import DOMAIN


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class GatewayFixture:
    """Signs identity assertions with the gateway seed. ``assert_identity`` is the port the approval channel calls."""

    def __init__(self, ed25519_seed_hex: str, *, issuer: str, key_id: str) -> None:
        self._key = SigningKey(bytes.fromhex(ed25519_seed_hex))
        self._issuer = issuer
        self._key_id = key_id
        self.assertions_issued = 0

    def assert_identity(
        self, *, subject: str, tenant: str, tool: str, args_binding_hash: str, now: datetime
    ) -> dict[str, Any]:
        claims = {
            "iss": self._issuer,
            "sub": subject,
            "aud": "aigov-core",
            "tenant": tenant,
            "tool_name": tool,
            "args_binding_hash": args_binding_hash,
            "iat": _iso(now),
            "exp": _iso(now + timedelta(seconds=120)),
            "jti": uuid.uuid4().hex,
        }
        signature = self._key.sign(DOMAIN + canonical_bytes(claims)).signature
        self.assertions_issued += 1
        return {"key_id": self._key_id, "claims": claims, "signature": base64.b64encode(signature).decode("ascii")}
