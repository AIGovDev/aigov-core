#!/usr/bin/env python3
"""Check the reviewed map between rust/src/pg_ledger.rs::append_stamped and formal/PgAuthorizationTransaction.tla.

What this checks (and nothing more):
  1. The operation sequence extracted from the Rust source equals the reviewed map, exactly and in order (the main
     function), and the same for the durability helpers the function calls.
  2. Every modeled operation names an action defined in the TLA+ module and listed in the model's Next relation.
  3. Every authorization-path action is the target of a modeled operation, or is implicit with a justification.
  4. Every operator used by Next is classified: an authorization-path action, or out of scope with a reason.
  5. Every unmodeled or test-only operation has an explicit status and a registered gap or assumption.

What this does NOT check: that Rust, SQLx, or PostgreSQL behave as the model says. Those are the assumptions listed in
the map (A-*) and are exercised by the integration and crash tests, not proven here.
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
SOURCE = ex.SOURCE

MODEL_PATH_ACTIONS = {
    "Begin",
    "PinAnchors",
    "CheckPolicyAndApproval",
    "ReserveApproval",
    "AppendEventAndHead",
    "SignAuthorization",
    "Commit",
    "Abort",
    "RetryIssued",
    "Disclose",
}
STATUSES = {"modeled", "unmodeled", "test_only"}

# Reviewed source-operation classification. Sequence equality alone is insufficient:
# without this contract an operation could be silently mapped to any existing TLA action.
# This guards the stated correspondence, but it does not prove that the action semantics
# implement the Rust/SQLx/PostgreSQL operation.
EXPECTED_CLASSIFICATION = [
    ("BEGIN", "modeled", "Begin", None),
    ("DURABILITY_CHECK", "unmodeled", None, "A-DURABILITY"),
    ("SQL", "unmodeled", None, "A-DURABILITY"),
    ("SQL", "modeled", "Begin", None),
    ("SQL", "modeled", "Begin", None),
    ("SQL", "unmodeled", None, "A-CLOCK"),
    ("CRASH_POINT", "test_only", None, None),
    ("SQL", "modeled", "CheckPolicyAndApproval", None),
    ("SQL", "modeled", "PinAnchors", None),
    ("SQL", "modeled", "PinAnchors", None),
    ("SQL", "modeled", "RetryIssued", None),
    ("SQL", "modeled", "RetryIssued", None),
    ("SQL", "modeled", "RetryIssued", None),
    ("ROLLBACK_BY_DROP", "modeled", "RetryIssued", None),
    ("BARRIER", "modeled", "Disclose", None),
    ("SQL", "modeled", "CheckPolicyAndApproval", None),
    ("SQL", "modeled", "CheckPolicyAndApproval", None),  # authorization revocations, read under the head lock
    ("SQL", "modeled", "CheckPolicyAndApproval", None),  # approval revocations, read under the head lock
    ("POLICY_CHECK", "modeled", "CheckPolicyAndApproval", None),
    ("STAMP", "unmodeled", None, "A-CLOCK"),
    ("SQL", "modeled", "CheckPolicyAndApproval", None),
    ("SQL", "modeled", "ReserveApproval", None),
    ("SQL", "modeled", "AppendEventAndHead", None),
    ("SQL", "modeled", "AppendEventAndHead", None),
    ("SIGN", "modeled", "SignAuthorization", None),
    ("SQL", "modeled", "SignAuthorization", None),
    ("CRASH_POINT", "test_only", None, None),
    ("COMMIT", "modeled", "Commit", None),
    ("CRASH_POINT", "test_only", None, None),
    ("BARRIER", "modeled", "Disclose", None),
]


def model_defines(text: str, name: str) -> bool:
    return re.search(rf"^{re.escape(name)}(\([^)]*\))?\s*==", text, re.MULTILINE) is not None


def next_relation(model_text: str) -> str | None:
    m = re.search(r"^Next ==(.*?)^Spec ==", model_text, re.MULTILINE | re.DOTALL)
    return m.group(1) if m else None


def check_sequence(
    label: str, source_keys: list[str], mapped_keys: list[str]
) -> list[str]:
    if source_keys == mapped_keys:
        return []
    errors: list[str] = []
    n = max(len(source_keys), len(mapped_keys))
    for i in range(n):
        a = source_keys[i] if i < len(source_keys) else "<missing>"
        b = mapped_keys[i] if i < len(mapped_keys) else "<missing>"
        if a != b:
            errors.append(f"{label}: operation {i} differs: source={a!r} map={b!r}")
            break
    if len(source_keys) != len(mapped_keys):
        errors.append(
            f"{label}: operation count differs: source={len(source_keys)} map={len(mapped_keys)}"
        )
    return errors


def check(map_doc: dict, source_text: str, model_text: str) -> list[str]:
    errors: list[str] = []
    ops = map_doc["operations"]
    body = ex.function_body(source_text)
    errors += check_sequence(
        "append_stamped",
        [t.key() for t in ex.extract(body)],
        [op["source_key"] for op in ops],
    )

    if len(ops) != len(EXPECTED_CLASSIFICATION):
        errors.append(
            f"reviewed operation classification has {len(EXPECTED_CLASSIFICATION)} entries, "
            f"map has {len(ops)} operations"
        )

    covered: set[str] = set()
    for op in ops:
        source_key = op.get("source_key")
        index = op.get("index")
        expected = (
            EXPECTED_CLASSIFICATION[index]
            if isinstance(index, int) and 0 <= index < len(EXPECTED_CLASSIFICATION)
            else None
        )
        if expected is None:
            errors.append(f"operation {op.get('index')}: no reviewed classification for {source_key!r}")
        else:
            actual = (op.get("kind"), op.get("status"), op.get("model_action"), op.get("gap"))
            if actual != expected:
                errors.append(
                    f"operation {op.get('index')}: classification for {source_key!r} "
                    f"is {actual!r}, expected reviewed classification {expected!r}"
                )
        status = op.get("status")
        action = op.get("model_action")
        if status not in STATUSES:
            errors.append(f"operation {op.get('index')}: unknown status {status!r}")
            continue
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
            else:
                covered.add(action)
        else:
            if action is not None:
                errors.append(
                    f"operation {op['index']}: {status} operations must have model_action null"
                )
            if status == "unmodeled":
                registry = {**map_doc.get("gaps", {}), **map_doc.get("assumptions", {})}
                if op.get("gap") not in registry:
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

    for name, spec in map_doc.get("helpers", {}).items():
        try:
            helper_body = ex.named_body(source_text, spec["header"])
        except SystemExit as exc:
            errors.append(f"helper {name}: {exc}")
            continue
        errors += check_sequence(
            f"helper {name}",
            [t.key() for t in ex.extract(helper_body)],
            [o["source_key"] for o in spec["operations"]],
        )
        for operation in spec["operations"]:
            expected = ("unmodeled", None, "A-DURABILITY")
            actual = (
                operation.get("status"),
                operation.get("model_action"),
                operation.get("gap"),
            )
            if actual != expected:
                errors.append(
                    f"helper {name}: classification for {operation.get('source_key')!r} "
                    f"is {actual!r}, expected {expected!r}"
                )

    next_text = next_relation(model_text)
    if next_text is None:
        errors.append("the TLA+ module has no Next relation delimited by Spec ==")
    else:
        for action in sorted(MODEL_PATH_ACTIONS):
            if not re.search(rf"\b{re.escape(action)}\b", next_text):
                errors.append(
                    f"model action {action} is defined but not a disjunct of Next"
                )

    out_of_scope = map_doc.get("out_of_scope_model_actions", [])
    reasons = map_doc.get("out_of_scope_reasons", {})
    for name in out_of_scope:
        if not model_defines(model_text, name):
            errors.append(
                f"out-of-scope action {name} is not defined in the model (stale entry)"
            )
        if not reasons.get(name):
            errors.append(f"out-of-scope action {name} lacks a reason")
    if next_text is not None:
        used = {
            n
            for n in re.findall(r"\b([A-Z][A-Za-z]*)\b", next_text)
            if model_defines(model_text, n)
        }
        for name in sorted(used - MODEL_PATH_ACTIONS - set(out_of_scope)):
            errors.append(
                f"model action {name} is in Next but neither an authorization-path action nor out of scope"
            )
    return errors


def main() -> int:
    map_doc = json.loads(MAP.read_text(encoding="utf-8"))
    errors = check(
        map_doc, SOURCE.read_text(encoding="utf-8"), MODEL.read_text(encoding="utf-8")
    )
    if errors:
        print("refinement map check FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    counts = {
        s: sum(1 for op in map_doc["operations"] if op["status"] == s) for s in STATUSES
    }
    print(
        f"refinement map check passed: {len(map_doc['operations'])} source operations "
        f"({counts['modeled']} modeled, {counts['unmodeled']} unmodeled, {counts['test_only']} test-only); "
        f"{len(MODEL_PATH_ACTIONS)} path actions covered; {len(map_doc.get('helpers', {}))} helper sequences checked"
    )
    open_items = sorted(
        {op["gap"] for op in map_doc["operations"] if op["status"] == "unmodeled"}
    )
    print(
        "unmodeled operations (assumptions or gaps):", ", ".join(open_items) or "none"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
