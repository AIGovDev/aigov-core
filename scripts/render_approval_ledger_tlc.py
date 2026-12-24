#!/usr/bin/env python3
"""Render bounded TLC constants from the scenario also exercised by the Rust HTTP test.

The shared scenario is executable traceability and a conformance test. It is not a proof that Rust refines this TLA+ model.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def safe_ids(name: str, values: object, *, minimum: int = 1) -> list[str]:
    if not isinstance(values, list) or len(values) < minimum:
        raise SystemExit(f"{name} must be a list with at least {minimum} value(s)")
    if any(
        not isinstance(value, str) or not SAFE_ID.fullmatch(value) for value in values
    ):
        raise SystemExit(f"{name} values must be bounded safe identifiers")
    if len(set(values)) != len(values):
        raise SystemExit(f"{name} values must be unique")
    return values


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit(
            "usage: render_approval_ledger_tlc.py SCENARIO.json OUTPUT.cfg"
        )
    source, output = map(Path, sys.argv[1:])
    data = json.loads(source.read_text(encoding="utf-8"))
    if data.get("schema_version") != 2:
        raise SystemExit("unsupported scenario schema_version")

    nodes = safe_ids("nodes", data.get("nodes"), minimum=2)
    policies = safe_ids("policy_revisions", data.get("policy_revisions"), minimum=2)
    keys = safe_ids("key_ids", data.get("key_ids"), minimum=2)
    tenant = data.get("tenant")
    approval = data.get("approval_event_id")
    tool_call = data.get("tool_call_id")
    requests = [data.get("first_call_event_id"), data.get("second_call_event_id")]
    bindings = [data.get("first_binding"), data.get("second_binding")]
    identifiers = [tenant, approval, tool_call, *requests, *bindings]
    if any(
        not isinstance(value, str) or not SAFE_ID.fullmatch(value)
        for value in identifiers
    ):
        raise SystemExit("scenario identifiers must be bounded safe strings")
    if requests[0] == requests[1] or bindings[0] == bindings[1]:
        raise SystemExit(
            "first and second calls must have distinct request ids and bindings"
        )
    if data.get("retry_event_id") != requests[0]:
        raise SystemExit("retry must use the original event id")
    if (
        data.get("initial_policy_revision") not in policies
        or data.get("initial_key_id") not in keys
    ):
        raise SystemExit(
            "initial policy and key must be members of their declared domains"
        )
    max_epoch = data.get("max_epoch")
    if not isinstance(max_epoch, int) or isinstance(max_epoch, bool) or max_epoch < 2:
        raise SystemExit("max_epoch must be an integer >= 2")
    expected = data.get("expected")
    required_expected = {
        "first_call": "authorized",
        "retry": "duplicate_same_record_without_authorization",
        "second_call": "approval_already_consumed",
        "committed_events": 2,
        "same_record_hash_on_retry": True,
        "second_call_has_authorization": False,
    }
    if expected != required_expected:
        raise SystemExit(
            "scenario expected outcomes do not match the executable contract"
        )

    # Keep the model finite. TLC explores leader transfer, key/policy changes, revocation, calls, and retries
    # over the same concrete identifiers used by the integration test.
    output.write_text(
        "SPECIFICATION Spec\n"
        "CONSTANTS\n"
        f"  Nodes = {{{', '.join(map(string, nodes))}}}\n"
        f"  Tenants = {{{string(tenant)}}}\n"
        f"  Approvals = {{{string(approval)}}}\n"
        f"  RequestIds = {{{', '.join(map(string, requests))}}}\n"
        f"  Bindings = {{{', '.join(map(string, bindings))}}}\n"
        f"  PolicyRevisions = {{{', '.join(map(string, policies))}}}\n"
        f"  Keys = {{{', '.join(map(string, keys))}}}\n"
        f"  MaxEpoch = {max_epoch}\n"
        '  NoLeader = "__no_leader__"\n'
        "INVARIANTS TypeOK SingleUse AtomicConsumption AuthorizationLedgerAgreement BoundApprovalAndPolicy RetryCannotRewrite\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
