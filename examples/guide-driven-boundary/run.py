"""Run a synthetic Guide reservation through the real AIGov SDK and Core.
Requires an isolated PostgreSQL instance and a built AIGov binary.
"""

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

HERE = Path(__file__).resolve().parent
CORE = Path(os.environ.get("AIGOV_ROOT", HERE)).resolve()
GUIDE = Path(os.environ["GUIDE_ROOT"]).resolve() / "prototype"
sys.path[:0] = [str(CORE / "python"), str(CORE / "examples/agent-reference"), str(GUIDE)]
from aigov_py.trusted.actors import AgentActor, ApproverActor
from aigov_py.trusted.core import CoreClient, Decision
from aigov_py.trusted.executor import Executor
from aigov_py.trusted.store import ExecutionStore
from aigov_py.trusted.store_admin import migrate
from aigov_py.trusted.tools import ToolSpec
from aigov_agent_reference.core_policy import policy_document
from service.trust_setup import build
from registered_reservation import load_reservation_graph, run_registered
from reservation import Rules, ReservationSubGuide

def main():
    binary = Path(os.environ["CORE_BINARY"]).resolve()
    db_url = os.environ["TEST_DATABASE_URL"]
    # This harness only accepts a disposable local database.
    from urllib.parse import urlparse
    if urlparse(db_url).hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("A disposable loopback PostgreSQL database is required")
    with tempfile.TemporaryDirectory(prefix="guide-aigov-") as tmp:
        work = Path(tmp)
        (work / "ledger").mkdir()
        doc = policy_document(read_tools=[], write_tools=["reserve_slot"], approval_max_age_seconds=60)
        config = build(work, document=doc, auth_ttl_seconds=60)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        env = {k:v for k,v in os.environ.items() if not k.startswith("AIGOV_")}
        env.update(config["env"])
        env.update(AIGOV_BIND=f"127.0.0.1:{port}", AIGOV_DATABASE_URL=db_url,
                   AIGOV_LEDGER_DIR=str(work / "ledger"))
        with (work / "core.log").open("w+") as log:
            proc = subprocess.Popen([str(binary)], env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT)
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        log.seek(0)
                        raise RuntimeError("Core exited: " + log.read()[-2500:])
                    try:
                        with urllib.request.urlopen(url + "/health", timeout=1) as r:
                            if r.status == 200:
                                break
                    except OSError:
                        time.sleep(1)
                else:
                    raise RuntimeError("Core health check timed out")
                state = config["state"]
                keys = state["keys"]
                tools = {"reserve_slot": ToolSpec("reserve_slot", "reservation:write", "write", "slot")}
                agent_core = CoreClient(url, keys["agent"])
                approver = ApproverActor(CoreClient(url, keys["maintainer"]),
                                         state["approver_identities"]["maintainer"], tools)
                executor_core = CoreClient(url, keys["executor"])
                store_path = work / "executor.sqlite"
                migrate(store_path, backup_dir=None)
                store = ExecutionStore(store_path)
                db = sqlite3.connect(work / "reservations.sqlite")
                sub = ReservationSubGuide(Rules("v1", frozenset({"alice"}), frozenset({"09:00", "10:00"})), db)
                graph = load_reservation_graph()
                calls = []
                def perform(tool, args, execution_id):
                    calls.append(execution_id)
                    receipt = run_registered(sub, graph, args["operation_id"],
                                             {"actor": args["actor"], "slot": args["slot"]})
                    return {"success": receipt.status == "CONFIRMED",
                            "data": {"guide_status": receipt.status},
                            "blocked_reason": None if receipt.status == "CONFIRMED" else receipt.status}
                executor = Executor(core=executor_core, public_key_b64=state["authorization_public_key"],
                                    audience=state["executor_audience"], store=store, tools=tools, performer=perform)
                results = []
                def authorize(op, args, approve=True):
                    run = "guide-" + uuid.uuid4().hex
                    agent = AgentActor(agent_core, run, tools)
                    tc = "call-" + uuid.uuid4().hex
                    req = agent.request_approval("reserve_slot", args, tc)
                    assert req.decision == Decision.ALLOW, ("request", req.decision, req.reason)
                    pending = agent.submit_write("reserve_slot", args, tc, req.event_id or "")
                    assert pending.decision == Decision.REQUIRE_APPROVAL, ("pending", pending.decision, pending.reason)
                    decision = approver.decide(run_id=run, request=req, tool="reserve_slot",
                                               args=args, tool_call_id=tc, approve=approve)
                    final = agent.submit_write("reserve_slot", args, tc, decision.event_id or "")
                    return run, final
                def execute(run, args, auth):
                    return executor.execute(run_id=run, tool="reserve_slot", arguments=args, signed=auth)
                def rows():
                    return db.execute("SELECT operation_id, actor, slot FROM reservations ORDER BY operation_id").fetchall()
                def record(name, **details):
                    results.append({"case": name, **details})
                fresh = {"operation_id":"r1","actor":"alice","slot":"09:00"}
                run, d = authorize("r1", fresh)
                assert d.decision == Decision.ALLOW and d.authorization, (d.decision, d.reason)
                auth = d.authorization
                changed = execute(run, {**fresh, "slot":"10:00"}, auth)
                assert not changed.executed and not rows() and not calls
                record("modified_arguments", reason=changed.reason, rows=0)
                out = execute(run, fresh, auth)
                assert out.executed and out.receipt_recorded and rows() == [("r1","alice","09:00")]
                record("fresh", executed=out.executed, receipt_recorded=out.receipt_recorded, rows=len(rows()))
                replay = execute(run, fresh, auth)
                assert not replay.executed and len(calls) == 1 and len(rows()) == 1
                record("replay", reason=replay.reason, performer_calls=len(calls))
                denied_args = {"operation_id":"r2","actor":"alice","slot":"10:00"}
                denied_run, denied = authorize("r2", denied_args, False)
                assert denied.decision != Decision.ALLOW and not denied.authorization and len(calls) == 1
                record("denied", decision=denied.decision.value, reason=denied.reason, performer_calls=len(calls))
                conflict_args = {"operation_id":"r3","actor":"alice","slot":"09:00"}
                run2, d2 = authorize("r3", conflict_args)
                assert d2.decision == Decision.ALLOW and d2.authorization
                conflict = execute(run2, conflict_args, d2.authorization)
                assert not conflict.executed and conflict.receipt_recorded
                assert len(rows()) == 1 and len(calls) == 2
                record("approved_conflict", reason=conflict.reason, receipt_recorded=conflict.receipt_recorded, rows=len(rows()))
                for r, expected_receipts in ((run, 1), (denied_run, 0), (run2, 1)):
                    ok, detail = executor_core.verify_run(r)
                    assert ok, ("ledger verification", detail)
                    events = executor_core.export(r).get("evidence_events", [])
                    receipts = sum(e.get("event_type") == "execution_receipt" for e in events)
                    assert receipts == expected_receipts, ("receipt count", receipts, expected_receipts)
                record("core_ledger", verified_runs=3, receipt_counts=[1, 0, 1])
                db.close()
                print(json.dumps({"results":results,"passed":True}, indent=2))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

if __name__ == "__main__":
    main()
