from __future__ import annotations

import io
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from aigov_py import cli, cli_exit, operator_doctor

REVISION = "a" * 40


def _config(origin: str, revision: str = REVISION) -> bytes:
    return (
        "[core]\n" + f'base_url = "{origin}"\nexpected_build_revision = "{revision}"\n'
    ).encode()


def _main_with_config(raw: bytes, *options: str) -> int:
    with (
        patch.object(Path, "is_file", return_value=True),
        patch.object(Path, "open", side_effect=lambda *a, **k: io.BytesIO(raw)),
    ):
        return cli.main(["doctor", "--config", "config.toml", *options])


def _result(capsys):
    streams = capsys.readouterr()
    assert not streams.err
    return json.loads(streams.out)


def test_invalid_config_never_probes_or_echoes_secrets(capsys):
    with (
        patch.object(operator_doctor, "_check_core") as core,
        patch.object(operator_doctor, "_check_database") as db,
    ):
        code = _main_with_config(
            _config("https://a:do-not-print@example.test"), "--probe-postgres"
        )
    assert code == cli_exit.EX_USAGE
    assert _result(capsys) == {
        "config": "INVALID",
        "core_health": "NOT_PROBED",
        "build_revision": "NOT_PROBED",
        "database": "NOT_PROBED",
    }
    core.assert_not_called()
    db.assert_not_called()


@pytest.mark.parametrize(
    ("origin", "rev"),
    [
        ("http://example.test", REVISION),
        ("http://127.0.0.1:99999", REVISION),
        ("https://example.test/path", REVISION),
        ("https://example.test?x=query-secret", REVISION),
        ("https://example.test", "main"),
    ],
)
def test_invalid_origin_or_revision(origin, rev, capsys):
    with patch.object(operator_doctor, "_check_core") as core:
        assert _main_with_config(_config(origin, rev)) == cli_exit.EX_USAGE
    assert _result(capsys)["config"] == "INVALID"
    core.assert_not_called()


def test_real_local_http_match_mismatch_unknown_and_no_redirect(capsys):
    paths = []
    cases = iter(
        [
            (200, {"ok": True, "build_revision": REVISION}),
            (200, {"ok": True, "build_revision": "b" * 40}),
            (200, {"ok": True}),
            (302, {}),
        ]
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            status, data = next(cases)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/should-not-follow")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cfg = _config(f"http://127.0.0.1:{server.server_port}")
        try:
            with patch.object(operator_doctor, "_check_database") as db:
                assert _main_with_config(cfg) == cli_exit.EX_OK
                assert _result(capsys) == {
                    "config": "OK",
                    "core_health": "OK",
                    "build_revision": "OK",
                    "database": "NOT_PROBED",
                }
                assert _main_with_config(cfg) == cli_exit.EX_ERR
                assert _result(capsys)["build_revision"] == "MISMATCH"
                assert _main_with_config(cfg) == cli_exit.EX_ERR
                assert _result(capsys)["build_revision"] == "UNKNOWN"
                assert _main_with_config(cfg) == cli_exit.EX_ERR
                assert _result(capsys)["core_health"] == "HTTP_ERROR"
            db.assert_not_called()
            assert paths == ["/health"] * 4
        finally:
            server.shutdown()
            thread.join(timeout=3)


@pytest.mark.parametrize(
    ("response", "expected", "code"),
    [
        (SimpleNamespace(returncode=0, stdout="1\n"), "OK", cli_exit.EX_OK),
        (
            SimpleNamespace(returncode=2, stdout=""),
            "CONNECTION_FAILED",
            cli_exit.EX_ERR,
        ),
        (SimpleNamespace(returncode=3, stdout=""), "PROBE_FAILED", cli_exit.EX_ERR),
        (
            FileNotFoundError("binary-private-path"),
            "CLIENT_UNAVAILABLE",
            cli_exit.EX_ERR,
        ),
        (subprocess.TimeoutExpired("secret", 6), "TIMEOUT", cli_exit.EX_ERR),
    ],
)
def test_postgres_selected_and_credential_free(
    response, expected, code, capsys, monkeypatch
):
    monkeypatch.setenv("PGSERVICE", "sandbox-secret")
    monkeypatch.setenv("PGOPTIONS", "-c default_transaction_read_only=off")
    kwargs = (
        {"side_effect": response}
        if isinstance(response, BaseException)
        else {"return_value": response}
    )
    with (
        patch.object(operator_doctor, "_check_core", return_value=("OK", "OK")),
        patch.object(operator_doctor.subprocess, "run", **kwargs) as psql,
    ):
        assert (
            _main_with_config(_config("https://example.test"), "--probe-postgres")
            == code
        )
    result = _result(capsys)
    assert result == {
        "config": "OK",
        "core_health": "OK",
        "build_revision": "OK",
        "database": expected,
    }
    args, call = psql.call_args
    assert args == (["psql", "-X", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"],)
    assert call["input"] == "SELECT 1;\n"
    assert (
        call["timeout"] == 6
        and "default_transaction_read_only=on" in call["env"]["PGOPTIONS"]
    )
    assert call["env"]["PGSERVICE"] == "sandbox-secret"


def test_legacy_alias_preserved(monkeypatch, capsys):
    monkeypatch.delenv("AIGOV_AUDIT_BASE_URL", raising=False)
    with patch.object(cli, "preflight", return_value=33) as legacy:
        assert cli.main(["doctor", "--local-only"]) == 33
    assert (
        legacy.call_args.kwargs["local_only"] and not legacy.call_args.kwargs["submit"]
    )
    assert "deprecated" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments",
    [
        ["doctor", "--probe-postgres"],
        ["doctor", "--with-submit", "--probe-postgres"],
        ["doctor", "--local-only", "--config", "test.toml"],
    ],
)
def test_mode_switches_cannot_be_combined(arguments, capsys):
    with (
        patch.object(cli, "preflight") as legacy,
        patch.object(operator_doctor, "run_configured_doctor") as native,
    ):
        assert cli.main(arguments) == cli_exit.EX_USAGE
    stream = capsys.readouterr()
    assert "error" in stream.err
    native.assert_not_called()
    legacy.assert_not_called()
