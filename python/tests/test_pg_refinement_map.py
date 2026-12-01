"""Mutation tests for the append_stamped refinement map (formal/refinement/append_stamped.map.json).

Each mutant is a deliberate change to the operation order or content of append_stamped. The checker must reject every
mutant, and must accept the unmodified source. These tests do not prove the implementation refines the model; they
show that the operation-level check is sensitive to the changes it is meant to catch.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_pg_refinement_map as chk
import pg_refinement_extract as ex

MAP = json.loads(
    (ROOT / "formal" / "refinement" / "append_stamped.map.json").read_text(
        encoding="utf-8"
    )
)
MODEL_TEXT = (ROOT / "formal" / "PgAuthorizationTransaction.tla").read_text(
    encoding="utf-8"
)
SOURCE_TEXT = (ROOT / "rust" / "src" / "pg_ledger.rs").read_text(encoding="utf-8")
BODY = ex.function_body(SOURCE_TEXT)


def _errors(body: str, mapping: dict = MAP) -> list[str]:
    return chk.check(mapping, body, MODEL_TEXT)


def test_unmodified_source_passes():
    assert _errors(BODY) == []


def test_commit_moved_before_signing_is_rejected():
    commit = "    tx.commit().await.map_err(store)?;\n"
    sign = "    if let Some(sign) = sign {"
    assert BODY.count(commit) == 1 and BODY.count(sign) == 1
    mutant = BODY.replace(commit, "").replace(sign, commit + sign)
    assert _errors(mutant), "a commit that precedes the signature must fail the check"


def test_approval_reservation_removed_is_rejected():
    start = BODY.index("    if let Some(approval) = req.consumes_approval {")
    end = BODY.index("    // 5. The chain.", start)
    mutant = BODY[:start] + BODY[end:]
    errors = _errors(mutant)
    assert errors, "removing the single-use reservation must fail the check"


def test_policy_check_moved_after_stamping_is_rejected():
    """The policy check is an operation in its own right; moving it after the event is stamped changes the sequence."""
    check_call = "    check(&run_events).map_err(AppendError::PolicyRejected)?;\n"
    assert BODY.count(check_call) == 1
    stamp_line = "    let event_json = stamp(now).map_err(AppendError::Store)?;\n"
    assert BODY.count(stamp_line) == 1
    mutant = BODY.replace(check_call, "").replace(stamp_line, stamp_line + check_call)
    assert _errors(mutant), (
        "moving the policy check after the stamp must fail the check"
    )


def test_lock_downgraded_to_plain_select_is_rejected():
    lock = "SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1 FOR UPDATE"
    assert BODY.count(lock) == 1
    mutant = BODY.replace(
        lock, "SELECT seq, head_hash FROM ledger_heads WHERE tenant_id = $1"
    )
    assert _errors(mutant), (
        "removing FOR UPDATE from the tenant head must fail the check"
    )


def test_unmapped_sql_statement_is_rejected():
    anchor = '    crash_point("pg_before_commit");\n'
    assert BODY.count(anchor) == 1
    extra = (
        '    sqlx::query("UPDATE ledger_heads SET updated_at = now() WHERE tenant_id = $1")\n'
        "        .bind(req.tenant).execute(&mut *tx).await.map_err(store)?;\n"
    )
    assert _errors(BODY.replace(anchor, extra + anchor)), (
        "an unmapped statement must fail the check"
    )


def test_head_update_removed_is_rejected():
    stmt = 'sqlx::query("UPDATE ledger_heads SET seq = $2, head_hash = $3, updated_at = now() WHERE tenant_id = $1")'
    assert BODY.count(stmt) == 1
    start = BODY.index(stmt)
    end = BODY.index(".map_err(store)?;", start) + len(".map_err(store)?;")
    assert _errors(BODY[:start] + BODY[end:]), (
        "removing the head update must fail the check"
    )


def test_map_naming_a_nonexistent_model_action_is_rejected():
    bad = copy.deepcopy(MAP)
    for op in bad["operations"]:
        if op["model_action"] == "Commit":
            op["model_action"] = "CommitAtomically"
            break
    assert _errors(BODY, bad), (
        "a map entry naming an undefined model action must fail the check"
    )


def test_missing_implicit_abort_justification_is_rejected():
    bad = copy.deepcopy(MAP)
    bad["implicit_model_actions"] = {}
    assert _errors(BODY, bad), (
        "Abort must be covered explicitly; a silent omission must fail the check"
    )


def test_unregistered_gap_is_rejected():
    bad = copy.deepcopy(MAP)
    for op in bad["operations"]:
        if op["status"] == "unmodeled":
            op["gap"] = "G9-NOT-REGISTERED"
            break
    assert _errors(BODY, bad)


def test_every_registered_gap_is_referenced_or_stale_entries_are_reported():
    referenced = {op["gap"] for op in MAP["operations"] if op["status"] == "unmodeled"}
    unreferenced = set(MAP["gaps"]) - referenced
    # G-entries that no operation refers to are allowed only if they are documented as such; none are expected today.
    assert not unreferenced, (
        f"register lists gaps that no operation uses: {sorted(unreferenced)}"
    )
