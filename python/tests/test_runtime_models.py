from __future__ import annotations

import json
import threading
import urllib.error
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from aigov_py._evidence_http import post_evidence_json
from aigov_py.runtime.client import (
    HttpRequestSpec,
    JsonHttpTransport,
    RuntimeGovernanceClient,
    compliance_summary_url,
)
from aigov_py.runtime.exceptions import (
    EvidenceIngestRejected,
    MalformedResponse,
    ServiceHTTPError,
    ValidationError,
)
from aigov_py.runtime.models import (
    ComplianceSummary,
    ComplianceVerdict,
    EvidenceEvent,
    EvidenceIngestResult,
)
from aigov_py.trusted.core import CoreClient, Decision


def test_evidence_event_validation_and_wire() -> None:
    ev = EvidenceEvent(
        event_id=" e1 ",
        event_type="model_trained",
        ts_utc="2026-01-01T00:00:00Z",
        actor="a",
        system="s",
        run_id="r1",
        payload={"k": "v"},
        environment=" staging ",
    )
    wire = ev.to_wire_dict()
    assert wire["event_id"] == "e1"
    assert wire["environment"] == "staging"
    assert wire["payload"] == {"k": "v"}

    with pytest.raises(ValueError):
        EvidenceEvent(
            event_id="",
            event_type="t",
            ts_utc="ts",
            actor="a",
            system="s",
            run_id="r",
            payload={},
        )


def test_evidence_ingest_result_from_response() -> None:
    body = {
        "ok": True,
        "record_hash": "h",
        "policy_version": "pv",
        "environment": "ci",
        "extra": 1,
    }
    r = EvidenceIngestResult.from_response(body)
    assert r.record_hash == "h"
    assert r.raw["extra"] == 1

    with pytest.raises(ValueError):
        EvidenceIngestResult.from_response({"ok": False})


def test_compliance_summary_parsing() -> None:
    ok_body = {
        "ok": True,
        "schema_version": "aigov.compliance_summary.v2",
        "policy_version": "pv",
        "run_id": "rid",
        "verdict": "VALID",
        "current_state": {"schema_version": "aigov.compliance_current_state.v2"},
    }
    s = ComplianceSummary.from_response(ok_body)
    assert s.ok is True
    assert s.verdict == ComplianceVerdict.VALID
    assert s.current_state is not None

    bad = {
        "ok": False,
        "schema_version": "aigov.compliance_summary.v2",
        "policy_version": "pv",
        "run_id": "rid",
        "error": "run_not_found",
        "code": "not_found",
        "message": "missing",
    }
    s2 = ComplianceSummary.from_response(bad)
    assert s2.ok is False
    assert s2.verdict is None


class _FakeTransport:
    def __init__(self, responses: list[dict]) -> None:
        self.responses = responses
        self.calls: list[HttpRequestSpec] = []

    def request_json(self, spec: HttpRequestSpec, *, timeout_sec: float | None = None) -> dict:
        self.calls.append(spec)
        return self.responses.pop(0)


def test_runtime_client_uses_transport() -> None:
    ft = _FakeTransport(
        [
            {"ok": True, "record_hash": "rh", "policy_version": "p", "environment": "ci"},
            {
                "ok": True,
                "schema_version": "aigov.compliance_summary.v2",
                "policy_version": "p",
                "run_id": "r1",
                "verdict": "BLOCKED",
                "current_state": {},
            },
        ]
    )
    client = RuntimeGovernanceClient("http://127.0.0.1:8088", transport=ft)
    ev = EvidenceEvent(
        event_id="1",
        event_type="t",
        ts_utc="ts",
        actor="a",
        system="s",
        run_id="r1",
        payload={},
    )
    out = client.submit_evidence(ev)
    assert out.record_hash == "rh"
    assert ft.calls[0].method == "POST"
    assert "/evidence" in ft.calls[0].url

    summary = client.get_compliance_summary("r1")
    assert summary.verdict == ComplianceVerdict.BLOCKED
    assert ft.calls[1].method == "GET"
    assert "run_id=r1" in ft.calls[1].url


def test_submit_evidence_rejected() -> None:
    ft = _FakeTransport([{"ok": False, "error": "dup", "message": "duplicate", "code": "dup"}])
    client = RuntimeGovernanceClient("http://127.0.0.1:8088", transport=ft)
    ev = EvidenceEvent(
        event_id="1",
        event_type="t",
        ts_utc="ts",
        actor="a",
        system="s",
        run_id="r1",
        payload={},
    )
    with pytest.raises(EvidenceIngestRejected):
        client.submit_evidence(ev)


def test_client_base_url_validation() -> None:
    with pytest.raises(ValidationError):
        RuntimeGovernanceClient("not-a-url")
    with pytest.raises(ValidationError):
        RuntimeGovernanceClient("http://127.0.0.1:8088", timeout_sec=0.0)


def test_compliance_summary_url_encodes() -> None:
    u = compliance_summary_url("http://x.test", "a b")
    assert "run_id=a+b" in u or "run_id=a%20b" in u


_MOCK_BEARER = "redirect-test-not-a-real-key"
_MOCK_PROJECT = "redirect-test-project"
_EVENT = EvidenceEvent(
    event_id="redirect-test",
    event_type="t",
    ts_utc="ts",
    actor="a",
    system="s",
    run_id="run",
    payload={},
)
_RESPONSE = {
    "ok": True,
    "record_hash": "test-hash",
    "policy_version": "test-version",
    "environment": "ci",
    "run_id": "run",
    "schema_version": "aigov.compliance_summary.v2",
    "verdict": "VALID",
}


@contextmanager
def _loopback_server(status=200, location=None):
    """Record each exchange on an isolated local HTTP server; never connect externally."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append(
                (
                    self.command,
                    self.path,
                    self.headers.get("Authorization"),
                    self.headers.get("X-AIGov-Project"),
                    body,
                )
            )
            # A convincing success payload on the redirect itself and the destination
            # must never turn a scoped 3xx into a successful authorization.
            self.send_response(200 if self.path == "/destination" else status)
            if location is not None and self.path != "/destination":
                self.send_header("Location", location)
            self.send_header("Content-Type", "application/json")
            payload = json.dumps(_RESPONSE).encode()
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _respond
        do_POST = _respond

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen
        finally:
            server.shutdown()
            thread.join(timeout=3)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("cross_origin", [False, True])
def test_scoped_http_clients_refuse_redirects(status, cross_origin, monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("AIGOV_API_KEY", _MOCK_BEARER)
    monkeypatch.setenv("AIGOV_PROJECT", _MOCK_PROJECT)
    with _loopback_server() as (target, target_seen):
        location = target + "/destination" if cross_origin else "/destination"
        with _loopback_server(status, location) as (source, source_seen):
            runtime = RuntimeGovernanceClient(
                source, api_key=_MOCK_BEARER, project=_MOCK_PROJECT
            )
            trusted = CoreClient(source, _MOCK_BEARER)
            with pytest.raises(ServiceHTTPError) as err:
                runtime.get_compliance_summary("run")
            assert err.value.status_code == status
            with pytest.raises(ServiceHTTPError) as err:
                runtime.submit_evidence(_EVENT)
            assert err.value.status_code == status
            decision = trusted.submit(_EVENT)
            assert decision.decision == Decision.INDETERMINATE
            assert decision.http_status == status
            assert decision.authorization is None
            assert trusted.status("run", "auth")[0] == status
            assert not trusted.health()
            assert not trusted.verify_run("run")[0]
            with pytest.raises(RuntimeError, match=f"HTTP {status}"):
                trusted.export("run")
            with pytest.raises(urllib.error.HTTPError) as err:
                post_evidence_json(
                    source + "/evidence",
                    _EVENT.to_wire_dict(),
                    treat_409_as_idempotent=True,
                )
            assert err.value.code == status

            assert len(source_seen) == 8
            assert all(exchange[1] != "/destination" for exchange in source_seen)
            assert all(
                exchange[2] == f"Bearer {_MOCK_BEARER}" for exchange in source_seen
            )
            assert (
                source_seen[0][3]
                == source_seen[1][3]
                == source_seen[-1][3]
                == _MOCK_PROJECT
            )
            assert target_seen == []


def test_scoped_direct_success_and_legacy_idempotence(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("AIGOV_API_KEY", _MOCK_BEARER)
    monkeypatch.setenv("AIGOV_PROJECT", _MOCK_PROJECT)
    with _loopback_server() as (source, seen):
        client = RuntimeGovernanceClient(
            source, api_key=_MOCK_BEARER, project=_MOCK_PROJECT
        )
        assert client.get_compliance_summary("run").verdict == ComplianceVerdict.VALID
        assert client.submit_evidence(_EVENT).record_hash == "test-hash"
        core = CoreClient(source, _MOCK_BEARER)
        assert core.submit(_EVENT).decision == Decision.ALLOW
        assert core.status("run", "auth")[0] == 200
        assert core.health()
        assert core.verify_run("run")[0]
        assert core.export("run")["ok"] is True
        assert (
            post_evidence_json(source + "/evidence", _EVENT.to_wire_dict())["ok"]
            is True
        )
        assert len(seen) == 8
        assert all(exchange[2] == f"Bearer {_MOCK_BEARER}" for exchange in seen)
    with _loopback_server(409) as (source, seen):
        assert post_evidence_json(
            source + "/evidence", _EVENT.to_wire_dict(), treat_409_as_idempotent=True
        ) == {
            "ok": True,
            "idempotent": True,
            "status_code": 409,
        }
        with pytest.raises(urllib.error.HTTPError) as err:
            post_evidence_json(source + "/evidence", _EVENT.to_wire_dict())
        assert err.value.code == 409
        assert len(seen) == 2


def test_unscoped_redirects_preserve_default_behavior(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.delenv("AIGOV_API_KEY", raising=False)
    monkeypatch.delenv("AIGOV_PROJECT", raising=False)
    with _loopback_server(302, "/destination") as (source, seen):
        assert RuntimeGovernanceClient(source).get_compliance_summary("run").ok
        assert post_evidence_json(source + "/evidence", _EVENT.to_wire_dict())["ok"]
        assert [exchange[1] for exchange in seen].count("/destination") == 2
        assert all(exchange[2] is None and exchange[3] is None for exchange in seen)
        with pytest.raises(ServiceHTTPError) as err:
            RuntimeGovernanceClient(
                source, project=_MOCK_PROJECT
            ).get_compliance_summary("run")
        assert err.value.status_code == 302
        assert [exchange[1] for exchange in seen].count("/destination") == 2


def test_injected_opener_is_preserved_and_non_success_status_rejected():
    opener = MagicMock()
    response = opener.open.return_value.__enter__.return_value
    # Use a context-manager mock explicitly as an injected opener is an advanced
    # trusted transport and must remain usable for caller-specific testing.
    response.status = 302
    response.read.return_value = json.dumps(_RESPONSE).encode()
    transport = JsonHttpTransport(opener=opener)
    with pytest.raises(MalformedResponse) as err:
        transport.request_json(HttpRequestSpec("GET", "http://example.test/", {}, None))
    assert err.value.status_code == 302
    opener.open.assert_called_once()
