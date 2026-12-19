#!/usr/bin/env python3
"""Read-only comparison of an approved build ID with an E2B sandbox's start build.

This probe only calls E2B's lifecycle Events API with HTTP GET. It does not create,
pause, resume, update, or terminate sandboxes. Supply the immutable build ID already
recorded by the AIGov approval flow and the target sandbox ID. If a sandbox has more
than one matching creation event, also supply its E2B sandbox execution ID.

Example::

    E2B_API_KEY=... python scripts/staging/e2b_build_provenance_check.py \
      --sandbox-id "$SANDBOX_ID" --approved-build-id "$APPROVED_BUILD_ID" \
      --out artifacts/e2b-build-provenance.json

Lifecycle events are retained by E2B for seven days by default. Exit 0 means an
unambiguous creation event matched the approved build; exit 1 means the check failed;
exit 2 means the check could not run or the response was invalid.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

API_ROOT = "https://api.e2b.app/events/sandboxes"
CREATED_EVENT = "sandbox.lifecycle.created"


def compare_build_provenance(
    events: list[dict[str, Any]],
    sandbox_id: str,
    approved_build_id: str,
    execution_id: str | None = None,
) -> dict[str, Any]:
    """Return a fail-closed comparison report for lifecycle events."""
    if not sandbox_id.strip():
        return _report("failed", "sandbox_id is empty", sandbox_id, approved_build_id)
    if not approved_build_id.strip():
        return _report("failed", "approved_build_id is empty", sandbox_id, approved_build_id)

    created = [
        event
        for event in events
        if isinstance(event, dict)
        and event.get("type") == CREATED_EVENT
        and event.get("sandboxId") == sandbox_id
        and (execution_id is None or event.get("sandboxExecutionId") == execution_id)
    ]
    if not created:
        return _report(
            "failed",
            "no matching sandbox.lifecycle.created event was found",
            sandbox_id,
            approved_build_id,
            execution_id,
        )
    if len(created) != 1:
        return _report(
            "failed",
            "multiple matching creation events; provide the exact sandbox execution ID",
            sandbox_id,
            approved_build_id,
            execution_id,
            matching_events=len(created),
        )

    event = created[0]
    observed_build_id = event.get("sandboxBuildId")
    if not isinstance(observed_build_id, str) or not observed_build_id.strip():
        return _report(
            "failed",
            "creation event has no sandboxBuildId; provenance is not established",
            sandbox_id,
            approved_build_id,
            execution_id,
            event_id=event.get("id"),
            timestamp=event.get("timestamp"),
        )

    result = "passed" if observed_build_id == approved_build_id else "failed"
    reason = (
        "observed sandbox build matches the approved build"
        if result == "passed"
        else "observed sandbox build does not match the approved build"
    )
    return _report(
        result,
        reason,
        sandbox_id,
        approved_build_id,
        event.get("sandboxExecutionId"),
        observed_build_id=observed_build_id,
        event_id=event.get("id"),
        timestamp=event.get("timestamp"),
        template_id=event.get("sandboxTemplateId"),
    )


def _report(
    result: str,
    reason: str,
    sandbox_id: str,
    approved_build_id: str,
    execution_id: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "schema": "aigov.e2b_build_provenance.v1",
        "source": "E2B lifecycle Events API",
        "read_only": True,
        "result": result,
        "reason": reason,
        "sandbox_id": sandbox_id,
        "sandbox_execution_id": execution_id,
        "approved_build_id": approved_build_id,
        **extra,
    }


def fetch_creation_events(
    api_key: str,
    sandbox_id: str,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Fetch creation events for one sandbox using an authenticated HTTP GET."""
    params = urlencode([("types", CREATED_EVENT), ("limit", "100"), ("orderAsc", "true")])
    url = f"{API_ROOT}/{quote(sandbox_id, safe='')}?{params}"
    request = Request(
        url,
        headers={"X-API-Key": api_key, "Accept": "application/json"},
        method="GET",
    )
    with urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"E2B Events API returned HTTP {response.status}")
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise ValueError("E2B Events API returned an unexpected response shape")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sandbox-id", required=True, help="E2B sandbox ID to verify")
    parser.add_argument(
        "--execution-id",
        help="Exact E2B sandbox execution ID if the sandbox has multiple creation events",
    )
    parser.add_argument(
        "--approved-build-id",
        required=True,
        help="Build ID from the AIGov approval evidence",
    )
    parser.add_argument(
        "--api-key-env",
        default="E2B_API_KEY",
        help="Environment variable containing the E2B project API key (default: E2B_API_KEY)",
    )
    parser.add_argument("--out", type=Path, help="Optional path for the JSON evidence report")
    args = parser.parse_args(argv)

    api_key = os.environ.get(args.api_key_env)
    if not api_key:
        print(f"BLOCKED: environment variable {args.api_key_env} is not set", file=sys.stderr)
        return 2

    try:
        events = fetch_creation_events(api_key, args.sandbox_id)
    except HTTPError as exc:
        print(f"BLOCKED: E2B Events API returned HTTP {exc.code}", file=sys.stderr)
        return 2
    except (URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
        print(f"BLOCKED: could not read E2B lifecycle events ({type(exc).__name__})", file=sys.stderr)
        return 2

    report = compare_build_provenance(
        events,
        args.sandbox_id,
        args.approved_build_id,
        args.execution_id,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    print(rendered)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["result"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
