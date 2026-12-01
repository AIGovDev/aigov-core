"""Independently verify the exported evidence from a smolagents demo run."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from aigov_py.audit_export_signing import validate_events_content_sha256
from aigov_py.trusted.evidence import offline_evidence_checks


def verify_demo_files(
    trace_path: Path,
    export_path: Path,
    *,
    trusted_public_key: str,
    expected_audience: str,
) -> list[dict[str, Any]]:
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    export = json.loads(export_path.read_text(encoding="utf-8"))
    if trace.get("schema_version") != "aigov.smolagents.demo.v1":
        raise ValueError("unsupported demo trace schema")
    run_id = str(trace.get("run_id") or "")
    exported_run_id = str(export.get("run", {}).get("run_id") or "")
    if not run_id or run_id != exported_run_id:
        raise ValueError("trace and audit export run IDs do not match")

    bundle = trace.get("authorization_bundle")
    if not isinstance(bundle, dict):
        raise TypeError("trace has no authorization bundle")
    public_key = str(trusted_public_key).strip()
    audience = str(expected_audience).strip()
    if not public_key or bundle.get("public_key") != public_key:
        raise ValueError(
            "trace public key does not match the separately supplied trust key"
        )
    if not audience or bundle.get("audience") != audience:
        raise ValueError("trace audience does not match the expected executor audience")
    authorizations = bundle.get("authorizations")
    if not isinstance(authorizations, list):
        raise TypeError("authorization bundle must contain an array")

    validate_events_content_sha256(export, run_id=run_id)
    checks = offline_evidence_checks(
        export,
        authorizations,
        public_key,
        audience,
        run_id,
    )
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--audit-export", required=True, type=Path)
    parser.add_argument(
        "--trusted-public-key",
        required=True,
        help="Expected authorization public key, obtained through a trusted channel.",
    )
    parser.add_argument("--expected-audience", required=True)
    args = parser.parse_args()

    try:
        checks = verify_demo_files(
            args.trace,
            args.audit_export,
            trusted_public_key=args.trusted_public_key,
            expected_audience=args.expected_audience,
        )
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"Offline demo verification failed: {exc}", file=sys.stderr)
        return 1

    for check in checks:
        state = "PASS" if check["ok"] else "FAIL"
        print(f"{state} {check['name']}: {check['detail']}")
    if not checks or not all(check["ok"] for check in checks):
        return 1
    print("Offline demo verification: all checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
