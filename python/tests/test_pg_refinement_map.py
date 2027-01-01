"""Mutation tests for the append_stamped refinement map (formal/refinement/append_stamped.map.json).

Each mutant is a deliberate change to the operation order or content of append_stamped (or to the model's Next
relation or the map's classification). The checker must reject every mutant and accept the unmodified inputs.
These tests do not prove the implementation refines the model; they show that the check is sensitive to the changes it
is meant to catch.
"""

from __future__ import annotations

import copy
import json
import re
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


def _with_body(body: str) -> str:
    """The whole source, with append_stamped replaced by a mutant body (the body occurs exactly once)."""
    assert SOURCE_TEXT.count(BODY) == 1
    return SOURCE_TEXT.replace(BODY, body)


def _errors(
    body: str | None = None, mapping: dict = MAP, model: str = MODEL_TEXT
) -> list[str]:
    source = SOURCE_TEXT if body is None else _with_body(body)
    return chk.check(mapping, source, model)


def test_unmodified_inputs_pass():
    assert _errors() == []


def test_commit_moved_before_signing_is_rejected():
    commit = "    tx.commit().await.map_err(store)?;\n"
    sign = "    if let Some(sign) = sign {"
    assert BODY.count(commit) == 1 and BODY.count(sign) == 1
    mutant = BODY.replace(commit, "").replace(sign, commit + sign)
    assert _errors(mutant), "a commit that precedes the signature must fail the check"


def test_approval_reservation_removed_is_rejected():
    start = BODY.index("    if let Some(approval) = req.consumes_approval {")
    end = BODY.index("    // 5. The chain.", start)
    assert _errors(BODY[:start] + BODY[end:]), (
        "removing the single-use reservation must fail the check"
    )


def test_policy_check_moved_after_stamping_is_rejected():
    """The policy check is an operation in its own right; moving it after the event is stamped changes the sequence."""
    check_call = (
        "    check(&CheckInput {\n"
        "        events: &run_events,\n"
        "        now,\n"
        "        authorization_revocations: &authorization_revocations,\n"
        "        approval_revocations: &approval_revocations,\n"
        "    })\n"
        "    .map_err(AppendError::PolicyRejected)?;\n"
    )
    stamp_line = "    let event_json = stamp(now).map_err(AppendError::Store)?;\n"
    assert BODY.count(check_call) == 1 and BODY.count(stamp_line) == 1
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
    pattern = r'sqlx::query\(\s*"UPDATE ledger_heads SET seq = \$2, head_hash = \$3, updated_at = now\(\) WHERE tenant_id = \$1"\s*,?\s*\)'
    matches = list(re.finditer(pattern, BODY))
    assert len(matches) == 1
    start = matches[0].start()
    end = BODY.index(".map_err(store)?;", start) + len(".map_err(store)?;")
    assert _errors(BODY[:start] + BODY[end:]), (
        "removing the head update must fail the check"
    )


def test_durability_barrier_query_change_is_rejected():
    """A helper called from append_stamped is part of the checked map, not outside it."""
    old = "SELECT count(*)::bigint FROM pg_stat_replication WHERE sync_state IN ('sync', 'quorum') AND flush_lsn >= $1::pg_lsn"
    assert SOURCE_TEXT.count(old) == 1
    mutant = SOURCE_TEXT.replace(old, old.replace("'sync', 'quorum'", "'sync'"))
    assert chk.check(MAP, mutant, MODEL_TEXT), (
        "a changed durability barrier query must be rejected"
    )


def test_map_naming_a_nonexistent_model_action_is_rejected():
    bad = copy.deepcopy(MAP)
    for op in bad["operations"]:
        if op["model_action"] == "Commit":
            op["model_action"] = "CommitAtomically"
            break
    assert _errors(None, bad), (
        "a map entry naming an undefined model action must fail the check"
    )


def test_existing_but_wrong_model_action_mapping_is_rejected():
    bad = copy.deepcopy(MAP)
    for op in bad["operations"]:
        if op["source_key"].startswith("INSERT INTO ledger_events"):
            op["model_action"] = "Begin"
            break
    assert _errors(None, bad), (
        "a syntactically valid but semantically wrong action mapping must fail the reviewed classification"
    )


def test_helper_cannot_be_reclassified_as_modeled():
    bad = copy.deepcopy(MAP)
    first = bad["helpers"]["verify_durability"]["operations"][0]
    first["status"] = "modeled"
    first["model_action"] = "Begin"
    first["gap"] = None
    assert _errors(None, bad), "durability helper operations remain explicit assumptions"


def test_missing_implicit_abort_justification_is_rejected():
    bad = copy.deepcopy(MAP)
    bad["implicit_model_actions"] = {}
    assert _errors(None, bad), (
        "Abort must be covered explicitly; a silent omission must fail the check"
    )


def test_unregistered_gap_is_rejected():
    bad = copy.deepcopy(MAP)
    for op in bad["operations"]:
        if op["status"] == "unmodeled":
            op["gap"] = "G9-NOT-REGISTERED"
            break
    assert _errors(None, bad)


def test_every_registered_gap_is_referenced():
    referenced = {op["gap"] for op in MAP["operations"] if op["status"] == "unmodeled"}
    unused_gaps = set(MAP.get("gaps", {})) - referenced
    assert not unused_gaps, (
        f"register lists gaps that no operation uses: {sorted(unused_gaps)}"
    )


def test_path_action_removed_from_next_is_rejected():
    """A defined but unreachable action must not count as modeled behaviour."""
    assert "  \\/ SignAuthorization\n" in MODEL_TEXT
    mutant_model = MODEL_TEXT.replace("  \\/ SignAuthorization\n", "", 1)
    errors = chk.check(MAP, SOURCE_TEXT, mutant_model)
    assert any("SignAuthorization" in e and "Next" in e for e in errors), errors


def test_unclassified_action_added_to_next_is_rejected():
    """A new action in Next that the map does not classify must fail, so it cannot escape the review."""
    extra_def = 'NewUnreviewedStep ==\n  /\\ phase = "idle"\n  /\\ UNCHANGED vars\n\n'
    mutant_model = MODEL_TEXT.replace("Next ==", extra_def + "Next ==", 1)
    mutant_model = mutant_model.replace(
        "  \\/ \\E r \\in Requests: RetryIssued(r)\n",
        "  \\/ \\E r \\in Requests: RetryIssued(r)\n  \\/ NewUnreviewedStep\n",
        1,
    )
    errors = chk.check(MAP, SOURCE_TEXT, mutant_model)
    assert any("NewUnreviewedStep" in e for e in errors), errors


def test_out_of_scope_action_without_reason_is_rejected():
    bad = copy.deepcopy(MAP)
    bad["out_of_scope_reasons"] = {}
    assert chk.check(bad, SOURCE_TEXT, MODEL_TEXT), (
        "an out-of-scope action must state why it is out of scope"
    )
