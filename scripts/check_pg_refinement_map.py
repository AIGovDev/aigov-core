#!/usr/bin/env python3
"""Check the reviewed map between rust/src/pg_ledger.rs::append_stamped and formal/PgAuthorizationTransaction.tla.

What this checks (and nothing more):
  1. The sequence of transaction operations extracted from the Rust source equals the reviewed map, exactly and in order.
     Any added, removed, reordered, or edited SQL statement or control operation fails until the map is reviewed.
  2. Every modeled operation names an action that is defined in the TLA+ module.
  3. Every action of the model's Next relation used on the authorization path is either the target of a modeled
     operation or listed as implicit with a justification.
  4. Every unmodeled or test-only operation has an explicit status; unmodeled operations name a registered gap.

What this does NOT check: that the Rust semantics, SQLx, or PostgreSQL behave as the model says. Those are the
assumptions listed in the map (A-*) and are exercised by the integration and crash tests, not proven here.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pg_refinement_extract as ex

MAP = ROOT / "formal" / "refinement" / "append_stamped.map.json"
MODEL = ROOT / "formal" / "PgAuthorizationTransaction.tla"
MODEL_PATH_ACTIONS = {
    "Begin",
    "PinAnchors",
    "CheckPolicyAndApproval",
    "ReserveApproval",
    "AppendEventAndHead",
    "SignAuthorization",
    "Commit",
    "Abort",
}
STATUSES = {"modeled", "unmodeled", "test_only"}


def model_defines(text: str, name: str) -> bool:
    return (
        re.search(rf"^{re.escape(name)}(\([^)]*\))?\s*==", text, re.MULTILINE)
        is not None
    )


def check(map_doc: dict, body: str, model_text: str) -> list[str]:
    errors: list[str] = []
    tokens = ex.extract(body)
    ops = map_doc["operations"]

    source_keys = [t.key() for t in tokens]
    mapped_keys = [op["source_key"] for op in ops]
    if source_keys != mapped_keys:
        n = max(len(source_keys), len(mapped_keys))
        for i in range(n):
            a = source_keys[i] if i < len(source_keys) else "<missing>"
            b = mapped_keys[i] if i < len(mapped_keys) else "<missing>"
            if a != b:
                errors.append(f"operation {i} differs: source={a!r} map={b!r}")
                break
        if len(source_keys) != len(mapped_keys):
            errors.append(
                f"operation count differs: source={len(source_keys)} map={len(mapped_keys)}"
            )

    covered: set[str] = set()
    for op in ops:
        status = op.get("status")
        if status not in STATUSES:
            errors.append(f"operation {op.get('index')}: unknown status {status!r}")
            continue
        action = op.get("model_action")
        if status == "modeled":
            if not action:
                errors.append(f"operation {op['index']}: modeled but no model_action")
            elif action not in MODEL_PATH_ACTIONS:
                errors.append(
                    f"operation {op['index']}: {action!r} is not an authorization-path action"
                )
            elif not model_defines(model_text, action):
                errors.append(
                    f"operation {op['index']}: model action {action!r} is not defined in the TLA+ module"
                )
            covered.add(action)
        else:
            if action is not None:
                errors.append(
                    f"operation {op['index']}: {status} operations must have model_action null"
                )
            if (
                status == "unmodeled"
                and op.get("gap") not in map_doc.get("gaps", {})
                and op.get("gap") not in map_doc.get("assumptions", {})
            ):
                errors.append(
                    f"operation {op['index']}: unregistered gap or assumption {op.get('gap')!r}"
                )

    for action, why in map_doc.get("implicit_model_actions", {}).items():
        if not why or len(why) < 20:
            errors.append(f"implicit action {action} lacks a justification")
        covered.add(action)

    for action in sorted(MODEL_PATH_ACTIONS - covered):
        errors.append(
            f"model action {action} is not covered by any operation or implicit justification"
        )

    for name in map_doc.get("out_of_scope_model_actions", []):
        if not model_defines(model_text, name):
            errors.append(
                f"out-of-scope action {name} is not defined in the model (stale entry)"
            )
    return errors


def main() -> int:
    map_doc = json.loads(MAP.read_text(encoding="utf-8"))
    body = ex.function_body(ex.SOURCE.read_text(encoding="utf-8"))
    model_text = MODEL.read_text(encoding="utf-8")
    errors = check(map_doc, body, model_text)
    if errors:
        print("refinement map check FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    modeled = sum(1 for op in map_doc["operations"] if op["status"] == "modeled")
    unmodeled = sum(1 for op in map_doc["operations"] if op["status"] == "unmodeled")
    tests = sum(1 for op in map_doc["operations"] if op["status"] == "test_only")
    print(
        f"refinement map check passed: {len(map_doc['operations'])} source operations "
        f"({modeled} modeled, {unmodeled} unmodeled, {tests} test-only); "
        f"{len(MODEL_PATH_ACTIONS)} path actions covered"
    )
    print(
        "open gaps:",
        ", ".join(
            sorted(
                {
                    op["gap"]
                    for op in map_doc["operations"]
                    if op["status"] == "unmodeled"
                }
            )
        ),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
