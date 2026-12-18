"""Deterministic orchestration only; Core and HTTP I/O stay in the Activity."""

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy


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
