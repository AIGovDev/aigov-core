"""Read-only configured operator checks for the native AIGov CLI."""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from aigov_py import cli_exit

_REVISION = re.compile(r"[a-f0-9]{40}")
_LIMIT = 65536


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _load_config(path: Path) -> tuple[str, str]:
    if not path.is_file():
        raise ValueError("configuration must be a regular TOML file")
    with path.open("rb") as stream:
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("configuration is too large")
    core = tomllib.loads(raw.decode("utf-8")).get("core")
    if not isinstance(core, dict) or set(core) != {
        "base_url",
        "expected_build_revision",
    }:
        raise ValueError(
            "configuration requires core.base_url and core.expected_build_revision"
        )
    origin = core["base_url"]
    revision = core["expected_build_revision"]
    if not isinstance(origin, str) or re.search(r"[^\x21-\x7e]|[\\]", origin):
        raise ValueError("invalid Core origin")
    url = urlsplit(origin)
    port = url.port
    if (
        url.scheme not in {"https", "http"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.path not in ("", "/")
        or "?" in origin
        or "#" in origin
        or port == 0
        or (
            url.scheme == "http"
            and url.hostname not in {"127.0.0.1", "::1", "localhost"}
        )
    ):
        raise ValueError("invalid Core origin")
    if not isinstance(revision, str) or _REVISION.fullmatch(revision) is None:
        raise ValueError("invalid expected Git revision")
    return origin.rstrip("/"), revision


def _check_core(origin: str, expected_revision: str) -> tuple[str, str]:
    # No redirect, configured proxy, API key, or credentials from the environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(origin + "/health", timeout=3) as response:
            data = response.read(_LIMIT + 1)
    except urllib.error.HTTPError:
        return "HTTP_ERROR", "UNKNOWN"
    except http.client.HTTPException:
        return "INVALID_RESPONSE", "UNKNOWN"
    except (OSError, ValueError):
        return "UNREACHABLE", "UNKNOWN"
    if len(data) > _LIMIT:
        return "INVALID_RESPONSE", "UNKNOWN"
    try:
        payload = json.loads(data)
    except (ValueError, RecursionError):
        return "INVALID_RESPONSE", "UNKNOWN"
    if not isinstance(payload, dict) or type(payload.get("ok")) is not bool:
        return "INVALID_RESPONSE", "UNKNOWN"
    health = "OK" if payload["ok"] else "UNHEALTHY"
    actual = payload.get("build_revision")
    revision = "UNKNOWN"
    if isinstance(actual, str) and _REVISION.fullmatch(actual) is not None:
        revision = "OK" if actual == expected_revision else "MISMATCH"
    return health, revision


def _check_database() -> str:
    # Let libpq read operator-configured service/password files. Never emit DSNs,
    # credentials, or raw server error text in the report.
    env = dict(os.environ)
    env.update(
        PGCONNECT_TIMEOUT="3",
        PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=3000",
    )
    try:
        proc = subprocess.run(
            ["psql", "-X", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
            input="SELECT 1;\n",
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            capture_output=True,
            timeout=6,
            check=False,
        )
    except FileNotFoundError:
        return "CLIENT_UNAVAILABLE"
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except OSError:
        return "PROBE_FAILED"
    if proc.returncode == 2:
        return "CONNECTION_FAILED"
    if proc.returncode != 0 or proc.stdout.strip() != "1":
        return "PROBE_FAILED"
    return "OK"


def run_configured_doctor(path: Path, *, probe_postgres: bool) -> int:
    result = {
        "config": "INVALID",
        "core_health": "NOT_PROBED",
        "build_revision": "NOT_PROBED",
        "database": "NOT_PROBED",
    }
    try:
        origin, revision = _load_config(path)
    except (OSError, ValueError, RecursionError):
        # Parser errors can include the file contents, and URL errors can echo
        # part of a URL. An invalid configuration never starts either probe.
        print(json.dumps(result, sort_keys=True))
        return cli_exit.EX_USAGE

    result["config"] = "OK"
    result["core_health"], result["build_revision"] = _check_core(origin, revision)
    if probe_postgres:
        result["database"] = _check_database()
    print(json.dumps(result, sort_keys=True))
    return (
        cli_exit.EX_OK
        if all(
            value == "OK" or key == "database" and value == "NOT_PROBED"
            for key, value in result.items()
        )
        else cli_exit.EX_ERR
    )
