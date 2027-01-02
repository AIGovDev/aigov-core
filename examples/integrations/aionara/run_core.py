"""Offline-only AIONARA-shaped adapter fixture using real AIGov Core."""

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")
import argparse
import json
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from adapter import OfflineWorker, canonical_digest

from aigov_py.trusted import (
    Decision, Integration, IntegrationConfig, Tool, migrate, start_core, stop_core,
)


def exercise(integration, callbacks):
    tool = "task.submit"
    args = {"task_id": "synthetic-001", "operation": "inspect"}
    call_id = "synthetic-call-001"
    request = integration.request_approval(tool, args, call_id)
    if request.decision is not Decision.ALLOW or not request.event_id:
        raise RuntimeError("Approval request was not recorded")
    approval = integration.approve("lead", request, tool, args, call_id)
    if approval.decision is not Decision.ALLOW:
        raise RuntimeError("Approval rejected")
    allowed = integration.call(tool, args, call_id, approval.event_id)
    if allowed.decision is not Decision.ALLOW or not allowed.authorization:
        raise RuntimeError("Expected signed authorization")
    outcome = integration.execute(tool, args, allowed)
    if not outcome.executed or not outcome.receipt_recorded:
        raise RuntimeError("Execution or local Core receipt failed")

    changed = {**args, "operation": "changed"}
    before = len(callbacks)
    try:
        replay = integration.execute_with(tool, changed, allowed.authorization)
    except Exception as exc:
        # Only a documented authorization refusal counts as a denial.
        from aigov_py.trusted import Refused
        if not isinstance(exc, Refused):
            raise
    else:
        if replay.executed:
            raise RuntimeError("Modified replay executed")
    denied = integration.call(tool, {"task_id": "synthetic-002", "operation": "inspect"}, "synthetic-call-002")
    if denied.decision is Decision.ALLOW or denied.authorization:
        raise RuntimeError("Unapproved write was authorized")
    if len(callbacks) != before or before != 1:
        raise RuntimeError("Unexpected callback count")
    receipt = {"task_id": "synthetic-001", "result": "synthetic"}
    # This fixture receipt is separate from the Core execution receipt.
    receipt_hash = canonical_digest(receipt)
    if canonical_digest(dict(receipt)) != receipt_hash or canonical_digest({**receipt, "result": "changed"}) == receipt_hash:
        raise RuntimeError("Fixture receipt digest check failed")
    checks = integration.verify([allowed.authorization])
    if not checks or not all(check["ok"] for check in checks):
        raise RuntimeError("Core evidence verification failed")
    return {"core_verdict": allowed.decision.value, "dispatch": outcome.executed,
            "aionara_status": "submitted (synthetic)", "fixture_receipt_sha256": receipt_hash,
            "core_receipt_recorded": outcome.receipt_recorded, "denied": denied.decision.value,
            "callback_count": len(callbacks), "core_evidence_verified": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--port", type=int, default=18589)
    args = parser.parse_args()
    db = urlparse(args.database_url)
    if db.scheme not in {"postgres", "postgresql"} or db.hostname not in {"localhost", "127.0.0.1", "::1"}:
        parser.error("Use a disposable loopback PostgreSQL database")
    callbacks = []

    worker = OfflineWorker()

    def perform(tool, arguments, execution_id):
        callbacks.append(arguments.copy())
        return worker(tool, arguments, execution_id)

    config = IntegrationConfig(tenant="aionara-fixture", policy_id="aionara-fixture",
        tools=(Tool("task.submit", "task:submit", "write", resource_key="task_id"),),
        approvers={"lead": "lead@example.test"}, agent_identity="agent:fixture",
        executor_identity="executor:fixture")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "core"
        running, prefix = start_core(config, root, port=args.port, mode="binary",
            binary=args.binary.resolve(), database_url=args.database_url)
        try:
            state = json.loads(running.state_file.read_text())
            work = Path(tmp) / "executor"
            work.mkdir()
            migrate(work / "executor.sqlite", backup_dir=None)
            integration = Integration(config, running.core_url, state, work, perform)
            result = exercise(integration, callbacks)
            if worker.status != "TASK_STATE_INPUT_REQUIRED" or worker.receipt is not None:
                raise RuntimeError("Submit must not imply acceptance or receipt")
            result.update(aionara_status=worker.status, aionara_receipt_present=False)
            print(json.dumps(result, indent=2))
        finally:
            stop_core(root, prefix)


if __name__ == "__main__":
    main()
