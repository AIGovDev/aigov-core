"""Distributed OIDC authentication with a controlled issuer, real Core processes, and one shared PostgreSQL database.

The issuer is a loopback server in this test. It serves a JWKS and signs RS256 tokens with keys generated in the test run. Two Core
processes validate the same tokens against the same JWKS. Each scenario checks a verdict, not only that the Core is up.

What this proves: the Core's OIDC verification, role mapping, and the authorization path behave as specified against a real issuer
endpoint over HTTP, across separate processes. What this does not prove: a production identity provider, network-level isolation between
identity provider and Core, or behavior under a real JWKS rotation schedule.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from test_pg_multihost_http import ADMIN_URL, RUN, TENANT, Core, _approval, _consequential, _inject_approval, database  # noqa: F401

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs AIGOV_TEST_PG_ADMIN_URL")
AUDIENCE = "aigov-audit"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class ControlledIssuer:
    """A loopback identity provider: a JWKS endpoint and a token signer. Keys are generated here and never stored."""

    def __init__(self) -> None:
        self.keys: dict[str, rsa.RSAPrivateKey] = {}
        self.published: set[str] = set()
        self._lock = threading.Lock()
        issuer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path != "/jwks":
                    self.send_response(404)
                    self.end_headers()
                    return
                with issuer._lock:
                    keys = []
                    for kid in sorted(issuer.published):
                        pub = issuer.keys[kid].public_key().public_numbers()
                        n = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
                        e = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
                        keys.append({"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig", "n": _b64u(n), "e": _b64u(e)})
                body = json.dumps({"keys": keys}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def issuer(self) -> str:
        return f"http://127.0.0.1:{self.port}/realm"

    @property
    def jwks_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/jwks"

    def add_key(self, kid: str, publish: bool = True) -> None:
        with self._lock:
            self.keys[kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            if publish:
                self.published.add(kid)

    def publish(self, kid: str) -> None:
        with self._lock:
            self.published.add(kid)

    def unpublish(self, kid: str) -> None:
        with self._lock:
            self.published.discard(kid)

    def token(self, kid: str, *, sub: str, client_id: str | None = None, iss: str | None = None, aud: str = AUDIENCE,
              exp_in: int = 600) -> str:
        now = int(time.time())
        payload = {"iss": iss or self.issuer, "aud": aud, "sub": sub, "iat": now, "exp": now + exp_in}
        if client_id:
            payload["client_id"] = client_id
        header = {"alg": "RS256", "typ": "JWT", "kid": kid}
        signing_input = f"{_b64u(json.dumps(header, separators=(',', ':')).encode())}.{_b64u(json.dumps(payload, separators=(',', ':')).encode())}"
        signature = self.keys[kid].sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{_b64u(signature)}"

    def close(self) -> None:
        self.server.shutdown()


HUMAN_APPROVER = "alice@example.test"
WORKLOAD = "svc-agent"


def _rules(issuer: str, *, include_workload: bool = True) -> str:
    rules = [{"issuer": issuer, "kind": "human", "match": HUMAN_APPROVER, "principal": "approver:alice",
              "identity": HUMAN_APPROVER, "role": "approver", "tenant": TENANT}]
    if include_workload:
        rules.append({"issuer": issuer, "kind": "workload", "match": WORKLOAD, "principal": "agent:svc",
                      "identity": WORKLOAD, "role": "agent", "tenant": TENANT})
    return json.dumps(rules)


def _oidc_env(issuer: ControlledIssuer, *, include_workload: bool = True) -> dict:
    return {
        "AIGOV_OIDC_ISSUER": issuer.issuer,
        "AIGOV_OIDC_AUDIENCE": AUDIENCE,
        "AIGOV_OIDC_JWKS_URL": issuer.jwks_url,
        "AIGOV_OIDC_RULES_JSON": _rules(issuer.issuer, include_workload=include_workload),
        "AIGOV_OIDC_ALLOW_LOOPBACK_JWKS": "1",
        "AIGOV_OIDC_JWKS_MIN_REFRESH_SECONDS": "1",
        "AIGOV_OIDC_JWKS_MAX_AGE_SECONDS": "10",
    }


@pytest.fixture()
def world(tmp_path, database):  # noqa: F811
    issuer = ControlledIssuer()
    issuer.add_key("k1")
    env = _oidc_env(issuer)
    a = Core(tmp_path, "oidc-a", db_url=database, migrate=True, extra_env=env)
    b = Core(tmp_path, "oidc-b", db_url=database, extra_env=env)
    a.db_url = b.db_url = database
    try:
        yield issuer, a, b, env, tmp_path, database
    finally:
        a.close()
        b.close()
        issuer.close()


def _approval_event(approval: str, call: str, approver: str = HUMAN_APPROVER) -> dict:
    event = _approval(approval, call)
    event["payload"]["approver"] = approver  # required by policy at ingest
    return event


def _approve(core: Core, token: str, call: str) -> str:
    """Record the human approval directly in the shared database, as the other multi-host tests do: the HTTP approval path requires a
    governance chain that is out of scope here. The human token's own HTTP authentication is checked in test_human_approval_is_authenticated_and_role_checked."""
    approval = f"human_approved-{uuid.uuid4().hex}"
    _inject_approval(core.db_url, approval, call)
    return approval


def test_valid_tokens_authorize_once_across_two_distributed_cores(world):
    issuer, a, b, *_ = world
    call = f"call-{uuid.uuid4().hex[:8]}"
    approver_token = issuer.token("k1", sub=HUMAN_APPROVER)
    agent_token = issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD)
    approval = _approve(a, approver_token, call)

    def attempt(core: Core, i: int):
        return core.post(_consequential(f"call-oidc-{i}-{uuid.uuid4().hex}", call, approval), key=agent_token)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda i: attempt(a if i % 2 else b, i), range(6)))
    authorized = [r for r in results if r[0] == 200 and r[1].get("execution_authorization")]
    refused = [r for r in results if r[0] == 400]
    assert len(authorized) == 1, results
    assert len(refused) == 5, [r[0] for r in results]


def test_issuer_audience_and_expiry_mismatches_are_refused_on_every_core(world):
    issuer, a, b, *_ = world
    call = f"call-{uuid.uuid4().hex[:8]}"
    approval = _approve(a, issuer.token("k1", sub=HUMAN_APPROVER), call)
    cases = {
        "issuer mismatch": issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD, iss="http://evil.test/realm"),
        "audience mismatch": issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD, aud="someone-else"),
        "expired": issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD, exp_in=-120),
    }
    for name, token in cases.items():
        for core in (a, b):
            status, body = core.post(_consequential(f"call-bad-{uuid.uuid4().hex}", call, approval), key=token)
            assert status == 401, (name, status, body)
            assert "execution_authorization" not in json.dumps(body), name


def test_a_key_rotated_in_is_refused_until_the_jwks_publishes_it_then_accepted(world):
    issuer, a, b, *_ = world
    call = f"call-{uuid.uuid4().hex[:8]}"
    approval = _approve(a, issuer.token("k1", sub=HUMAN_APPROVER), call)
    issuer.add_key("k2", publish=False)  # signed, but not yet in the JWKS
    rotated = issuer.token("k2", sub=WORKLOAD, client_id=WORKLOAD)
    status, body = b.post(_consequential(f"call-rot-{uuid.uuid4().hex}", call, approval), key=rotated)
    assert status == 401, (status, body)
    issuer.publish("k2")
    time.sleep(2.5)  # longer than the minimum refresh interval
    status, body = b.post(_consequential(f"call-rot2-{uuid.uuid4().hex}", call, approval), key=rotated)
    assert status == 200 and body.get("execution_authorization"), (status, body)


def test_human_approval_is_authenticated_and_role_checked(world):
    """A human token maps to the approver role: it passes authentication and the role check, and the policy's governance requirement is
    the only refusal. A workload token is refused by role before the policy is consulted."""
    issuer, a, b, *_ = world
    call = f"call-{uuid.uuid4().hex[:8]}"
    status, body = a.post(_approval_event(f"human_approved-{uuid.uuid4().hex}", call), key=issuer.token("k1", sub=HUMAN_APPROVER))
    assert status not in (401, 403), (status, body)
    assert "policy_violation" in json.dumps(body) or status == 200, (status, body)


def test_workload_impersonation_and_workload_approval_are_refused(world):
    issuer, a, b, *_ = world
    call = f"call-{uuid.uuid4().hex[:8]}"
    # A workload client names a human in sub. It must not take the human's role.
    impersonating = issuer.token("k1", sub=HUMAN_APPROVER, client_id=WORKLOAD)
    approval_try = f"human_approved-{uuid.uuid4().hex}"
    status, body = a.post(_approval_event(approval_try, call), key=impersonating)
    assert status in (401, 403), (status, body)
    # A workload token may not approve, even with its own identity: approval is for humans only.
    status, body = a.post(_approval_event(f"human_approved-{uuid.uuid4().hex}", call), key=issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD))
    assert status in (401, 403), (status, body)


def test_a_principal_removed_from_the_rules_is_refused_after_restart(world):
    issuer, a, b, env, tmp_path, database = world  # noqa: F811
    call = f"call-{uuid.uuid4().hex[:8]}"
    approval = _approve(a, issuer.token("k1", sub=HUMAN_APPROVER), call)
    revoked_env = {**env, "AIGOV_OIDC_RULES_JSON": _rules(issuer.issuer, include_workload=False)}
    b.close()
    b2 = Core(tmp_path, "oidc-b2", db_url=database, extra_env=revoked_env)
    b2.db_url = database
    try:
        status, body = b2.post(_consequential(f"call-rev-{uuid.uuid4().hex}", call, approval),
                               key=issuer.token("k1", sub=WORKLOAD, client_id=WORKLOAD))
        assert status in (401, 403), (status, body)
    finally:
        b2.close()
