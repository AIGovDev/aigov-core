#!/usr/bin/env python3
"""Render finite TLC constants from the scenario also exercised by Rust tests.

This makes the model and implementation consume identical tenant, approval,
and decision identifiers. It is executable traceability, not a proof that the
Rust implementation refines the TLA+ specification.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: render_approval_ledger_tlc.py SCENARIO.json OUTPUT.cfg")
    source, output = map(Path, sys.argv[1:])
    data = json.loads(source.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise SystemExit("unsupported scenario schema_version")
    tenant = data["tenant"]
    approval = data["approval_event_id"]
    calls = [data["first_call_event_id"], data["second_call_event_id"]]
    identifiers = [tenant, approval, *calls]
    if any(not isinstance(value, str) or not SAFE_ID.fullmatch(value) for value in identifiers):
        raise SystemExit("scenario identifiers must be bounded safe strings")
    if data["retry_event_id"] != data["first_call_event_id"]:
        raise SystemExit("retry must use the original event id")
    expected = data["expected"]
    if expected != {
        "first_call": "authorized",
        "retry": "duplicate_same_authorization",
        "second_call": "approval_consumed",
        "committed_events": 2,
    }:
        raise SystemExit("scenario expected outcomes do not match the executable contract")
    # TLA+ string literals avoid the unsafe identifier conversion used for untrusted input.
    quote = lambda value: json.dumps(value, ensure_ascii=True)
    output.write_text(
        "SPECIFICATION Spec\n"
        "CONSTANTS\n"
        f"  Tenants = {{{quote(tenant)}}}\n"
        f"  Approvals = {{{quote(approval)}}}\n"
        f"  Decisions = {{{', '.join(quote(value) for value in calls)}}}\n"
        "INVARIANTS TypeOK Authorized SingleUse Atomic\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
