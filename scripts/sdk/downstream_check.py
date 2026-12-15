#!/usr/bin/env python3
"""Downstream integration check for the installed aigov-py wheel. Run it with the interpreter in which the wheel is installed.

It imports only the installed package (aigov_py), never the source tree, and exercises the SDK's fencing surface against real services:
- the fenced target on a PostgreSQL database: an applied mutation, a replay that applies nothing, and a stale epoch that writes nothing;
- strict mode refusing an unsupported target before any mutation;
- an unfenced request refused;
- authority acceptance against a real etcd quorum, when ETCD_ENDPOINTS is set: the current epoch is accepted and a stale one refused.

Usage: downstream_check.py <postgres-dsn> [<etcd-endpoints-comma-separated> <cluster-name>]
Exit 0 only if every check passes. Prints one line per check.
"""

from __future__ import annotations

import sys
import uuid


def main(argv: list[str]) -> int:
    if len(argv) not in (1, 3):
        print(__doc__)
        return 2
    import aigov_py
    from aigov_py import fenced_target as ft

    print("installed package:", aigov_py.__file__)
    dsn = argv[0]
    failures = []

    def check(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            failures.append(name)

    target = ft.FencedTarget(dsn)
    target.install(open(_schema_path()).read())
    resource = f"downstream-{uuid.uuid4().hex[:8]}"
    target.advance_epoch(resource, 5)

    first = ft.execute(target, resource=resource, authorization_id=f"auth-{uuid.uuid4().hex}", epoch=5, key="k", value="v1", payload={"v": 1})
    check("current epoch applies once", first["applied"] and not first["replayed"])
    auth_id = f"auth-replay-{uuid.uuid4().hex}"
    ft.execute(target, resource=resource, authorization_id=auth_id, epoch=5, key="r", value="x", payload={"r": 1})
    replay = ft.execute(target, resource=resource, authorization_id=auth_id, epoch=5, key="r", value="x", payload={"r": 1})
    check("replay returns the recorded outcome and applies nothing", replay["replayed"] is True)

    try:
        ft.execute(target, resource=resource, authorization_id=f"auth-stale-{uuid.uuid4().hex}", epoch=4, key="k", value="stale", payload={})
        check("stale epoch is refused", False)
    except ft.StaleEpoch:
        check("stale epoch is refused", True)
    check("stale epoch wrote nothing", target.read(resource, "k") == ("v1", 5))

    class ThirdPartyApi:
        capability = ft.UNFENCED_HTTP

        def apply_mutation(self, *a, **k):  # must not be reached
            raise AssertionError("unsupported target received a mutation")

    try:
        ft.execute(ThirdPartyApi(), resource="r", authorization_id="a", epoch=1, key="k", value="v", payload={})
        check("unsupported target is refused in strict mode", False)
    except ft.Unfenced:
        check("unsupported target is refused in strict mode", True)

    try:
        ft.execute(target, resource=resource, authorization_id=f"auth-none-{uuid.uuid4().hex}", epoch=None, key="k", value="v", payload={})
        check("unfenced request is refused", False)
    except ft.Unfenced:
        check("unfenced request is refused", True)

    if len(argv) == 3:
        from aigov_py import fencing_authority as fa

        endpoints = argv[1].split(",")
        authority = fa.Authority(endpoints, cluster=argv[2], ttl_seconds=10, timeout=3.0)
        lease = authority.acquire("downstream-node")
        check("authority accepts the current epoch", fa.executor_accepts(authority, lease.epoch))
        check("authority refuses a stale epoch", not fa.executor_accepts(authority, lease.epoch - 1))
        authority.release(lease)

    print("summary:", "all checks passed" if not failures else f"{len(failures)} failed")
    return 0 if not failures else 1


def _schema_path() -> str:
    """The reference target schema ships with the test fixtures; a downstream deployment applies its own migration."""
    import os

    here = os.environ.get("AIGOV_SDK_SCHEMA", "")
    if not here:
        raise SystemExit("set AIGOV_SDK_SCHEMA to the reference target schema (python/tests/fixtures/fenced_target_schema.sql)")
    return here


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
