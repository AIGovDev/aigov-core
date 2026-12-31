"""What the trusted executor raises, and the one clock constant it uses.

The v1 authorization verifier (Ed25519, pinned key or registry) is retired. Executors verify the hybrid authorization contract
(``hybrid.py``) against a public trust document, and refuse the retired format as ``downgrade_refused``. Nothing in this package signs
an authorization: signing belongs to Core, and approvals to the approval channel behind the identity gateway.
"""

from __future__ import annotations

# Allowed clock skew between an executor and the time an authorization was issued.
CLOCK_SKEW_SECONDS = 5


class Refused(Exception):
    """An operation the executor will not perform. ``reason`` is a stable lowercase code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
