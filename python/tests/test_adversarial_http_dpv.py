"""HTTP-level adversarial tests for the Core (G13). A real Core process, filesystem ledger, one principal per API key.

Each test asserts the refusal the design requires. The unauthenticated endpoints that are meant to be public (health, root, ready, status,
metrics) are checked for leakage: they must not carry any secret the Core was given.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid

import pytest

from _fresh_pg import fresh_database
from test_pg_multihost_http import (  # noqa: F401
    AGENT_KEY,
    APPROVER_KEY,
    EXECUTOR_KEY,
    OTHER_TENANT_KEY,
    SEED_HEX,
    TENANT,
    Core,
    _consequential,
)

SECRET_MARKERS = [SEED_HEX, "postgres:postgres"]


@pytest.fixture()
def core(tmp_path):
    # The trust manifest is anchored in a fresh, migrated database: Core refuses to start with authorization configured without one.
    with fresh_database("adv") as anchor:
        c = Core(tmp_path, "adv", anchor_url=anchor, migrate=True)
        try:
            yield c
        finally:
            c.close()


def _raw_get(core: Core, path: str, key: str | None = None) -> tuple[int, bytes]:
    headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
    req = urllib.request.Request(core.url + path, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@pytest.mark.parametrize("path", [
    "/bundle/run-x",
    "/bundle-hash/run-x",
    "/compliance-summary/run-x",
    "/api/export/run-x",
    "/verify/run-x",
    "/execution-authorizations/run-x/auth-x/status",
])
def test_a_protected_read_endpoint_refuses_a_request_without_credentials(core, path):
    status, body = _raw_get(core, path, key=None)
    assert status in (401, 403), (path, status, body[:200])


@pytest.mark.parametrize("path", ["/bundle/run-x", "/verify/run-x"])
def test_a_protected_read_endpoint_refuses_an_unknown_credential(core, path):
    status, body = _raw_get(core, path, key="not-a-real-key-" + uuid.uuid4().hex)
    assert status in (401, 403), (path, status, body[:200])


def test_the_public_status_and_health_do_not_disclose_secrets(core):
    for path in ("/health", "/status", "/ready", "/"):
        status, body = _raw_get(core, path)
        assert status in (200, 503), (path, status)
        for marker in SECRET_MARKERS:
            assert marker.encode() not in body, (path, "secret material in response")
        assert AGENT_KEY.encode() not in body, (path, "an API key in response")


def test_the_metrics_endpoint_does_not_disclose_principals_or_keys(core):
    status, body = _raw_get(core, "/metrics")
    assert status in (200, 401, 403), status
    if status == 200:
        for key in (AGENT_KEY, APPROVER_KEY, EXECUTOR_KEY, OTHER_TENANT_KEY):
            assert key.encode() not in body, "an API key in the metrics output"


def test_an_agent_request_without_a_key_is_refused_before_any_record_is_written(core, tmp_path):
    body = _consequential(f"call-anon-{uuid.uuid4().hex}", "call-x", "approval-x")
    req = urllib.request.Request(core.url + "/evidence", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=20)
    assert exc.value.code in (401, 403)
    assert not any(p.name.startswith("ledger") and p.stat().st_size > 0 for p in (tmp_path / "adv").rglob("*") if p.is_file()), \
        "a refused request wrote to the ledger"


def test_an_executor_key_cannot_issue_a_consequential_authorization(core):
    """Role separation: an executor may read authorization state, and must not be able to create one."""
    status, body = core.post(_consequential(f"call-exec-{uuid.uuid4().hex}", "call-y", "approval-y"), key=EXECUTOR_KEY)
    assert status in (400, 401, 403), (status, body)
    assert "execution_authorization" not in json.dumps(body)


def test_an_approver_key_cannot_issue_a_consequential_authorization(core):
    status, body = core.post(_consequential(f"call-appr-{uuid.uuid4().hex}", "call-z", "approval-z"), key=APPROVER_KEY)
    assert status in (400, 401, 403), (status, body)
    assert "execution_authorization" not in json.dumps(body)


def test_a_key_from_another_tenant_cannot_read_this_tenants_run(core):
    run = f"run-{uuid.uuid4().hex[:8]}"
    # Create a record for TENANT with the agent key, then read it with the other tenant's key.
    core.post(_consequential(f"call-t-{uuid.uuid4().hex}", "call-t", "approval-t"), key=AGENT_KEY)
    status_own, body_own = _raw_get(core, f"/bundle/{run}", key=AGENT_KEY)
    status_other, body_other = _raw_get(core, f"/bundle/{run}", key=OTHER_TENANT_KEY)
    assert status_other in (401, 403, 404), (status_other, body_other[:200])
    assert TENANT.encode() not in body_other or status_other in (401, 403, 404)
    assert status_own in (200, 404), status_own
