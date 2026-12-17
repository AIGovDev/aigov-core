"""Show why a durable workflow checkpoint is not permission to execute."""

import argparse
import asyncio
import json
import tempfile
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from aigov_py.trusted import (
    Decision,
    Integration,
    IntegrationConfig,
    Tool,
    migrate,
    start_core,
    stop_core,
)
from temporalio import activity, workflow
from temporalio.common import RetryPolicy
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker


@workflow.defn
class TicketChange:
    def __init__(self) -> None:
        self.resume_requested = False
        self.waiting = False

    @workflow.query
    def waiting_for_resume(self) -> bool:
        return self.waiting

    @workflow.signal
    def resume(self) -> None:
        self.resume_requested = True

    @workflow.run
    async def run(self, approval_id: str) -> dict:
        self.waiting = True
        await workflow.wait_condition(lambda: self.resume_requested)
        return await workflow.execute_activity(
            "execute_ticket_change",
            approval_id,
            start_to_close_timeout=timedelta(seconds=30),
            # One attempt in this example. Crash-after-effect recovery and
            # application-level retry semantics are a separate problem.
            retry_policy=RetryPolicy(maximum_attempts=1),
        )


async def exercise(env, integration, effects, *, revoke: bool) -> dict:
    suffix = uuid4().hex
    call_id = suffix
    tool = "update_ticket"
    args = {"ticket_id": "demo-" + suffix, "status": "closed"}

    request = integration.request_approval(tool, args, call_id)
    if request.decision is not Decision.REQUIRE_APPROVAL or not request.event_id:
        raise RuntimeError(f"Expected approval request, got {request.decision}")
    approval = integration.approve("lead", request, tool, args, call_id)
    if approval.decision is not Decision.ALLOW or not approval.event_id:
        raise RuntimeError(f"Expected approval, got {approval.decision}")
    approvals = []
    observed_before = len(effects)

    @activity.defn(name="execute_ticket_change")
    async def execute_ticket_change(approval_id: str) -> dict:
        # Workflow history stores an approval reference, not a signing key
        # or bearer authorization. Revalidate exact tool arguments at execution.
        decision = integration.call(tool, args, call_id, approval_id)
        if decision.decision is not Decision.ALLOW:
            return {
                "decision": decision.decision.value,
                "executed": False,
                "receipt": False,
                "reason": decision.reason,
            }
        if not decision.authorization:
            raise RuntimeError("ALLOW did not return a signed authorization")
        approvals.append(decision.authorization)
        outcome = integration.execute(tool, args, decision)
        return {
            "decision": decision.decision.value,
            "executed": outcome.executed,
            "receipt": outcome.receipt_recorded,
            "reason": outcome.reason,
        }

    queue = "aigov-ticket-" + suffix
    async with Worker(env.client, task_queue=queue, workflows=[TicketChange]):
        handle = await env.client.start_workflow(
            TicketChange.run,
            approval.event_id,
            id=queue,
            task_queue=queue,
            execution_timeout=timedelta(minutes=2),
        )
        async with asyncio.timeout(30):
            while not await handle.query(TicketChange.waiting_for_resume):
                await asyncio.sleep(0.1)

    # The first Worker has stopped and no Worker is polling this queue.
    if revoke:
        revocation = integration.revoke(
            "lead", approval.event_id, "synthetic approval withdrawal"
        )
        if revocation.decision is not Decision.ALLOW:
            raise RuntimeError(f"Expected revocation, got {revocation.decision}")
    await handle.signal(TicketChange.resume)
    async with Worker(
        env.client,
        task_queue=queue,
        workflows=[TicketChange],
        activities=[execute_ticket_change],
    ):
        result = await asyncio.wait_for(handle.result(), timeout=45)

    expected = {
        "decision": "DENY" if revoke else "ALLOW",
        "executed": not revoke,
        "receipt": not revoke,
    }
    if any(result.get(key) != value for key, value in expected.items()):
        raise RuntimeError(f"Unexpected result: {result}")
    if revoke and result.get("reason") != "approval_revoked":
        raise RuntimeError(f"Unexpected denial reason: {result}")
    effect_count = len(effects) - observed_before
    if effect_count != int(not revoke):
        raise RuntimeError(f"Unexpected number of synthetic effects: {effect_count}")
    checks = integration.verify(approvals)
    if not checks or not all(check["ok"] for check in checks):
        raise RuntimeError(f"Evidence verification failed: {checks}")
    return {
        "approval": "revoked" if revoke else "current",
        **result,
        "synthetic_effects": effect_count,
        "evidence_verified": True,
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument(
        "--database-url", required=True, help="Disposable loopback PostgreSQL database"
    )
    parser.add_argument("--port", type=int, default=18589)
    args = parser.parse_args()
    db = urlparse(args.database_url)
    if db.scheme not in {"postgres", "postgresql"} or db.hostname not in {
        "127.0.0.1",
        "::1",
        "localhost",
    }:
        parser.error("--database-url must be a disposable loopback PostgreSQL database")
    config = IntegrationConfig(
        tenant="temporal-demo",
        policy_id="temporal-demo",
        tools=(
            Tool("update_ticket", "ticket:write", "write", resource_key="ticket_id"),
        ),
        approvers={"lead": "lead@example.test"},
        agent_identity="agent:temporal",
        executor_identity="executor:temporal",
    )
    effects = []

    def perform(tool, arguments, execution_id):
        effects.append((tool, arguments, execution_id))
        return {"success": True, "data": {"synthetic": True}}

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "core"
        running, prefix = start_core(
            config,
            root,
            port=args.port,
            mode="binary",
            binary=args.binary.resolve(),
            database_url=args.database_url,
        )
        try:
            state = json.loads(running.state_file.read_text())
            async with await WorkflowEnvironment.start_local(
                dev_server_download_version="1.10.2"
            ) as env:
                # A separate Core run and executor store for each scenario.
                for revoke in (False, True):
                    work = root / ("revoked" if revoke else "current")
                    work.mkdir()
                    migrate(work / "executor.sqlite", backup_dir=None)
                    integration = Integration(
                        config, running.core_url, state, work, perform
                    )
                    print(
                        json.dumps(
                            await exercise(env, integration, effects, revoke=revoke)
                        ),
                        flush=True,
                    )
        finally:
            stop_core(root, prefix)


if __name__ == "__main__":
    asyncio.run(main())
