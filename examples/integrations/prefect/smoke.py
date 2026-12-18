"""Exercise the actual Prefect Pause/Resume API on an isolated local server."""

import asyncio
import json
from uuid import uuid4

from prefect import __version__
from prefect.client.orchestration import get_client
from prefect.client.schemas.filters import FlowRunFilter, FlowRunFilterName
from httpx import HTTPStatusError
from prefect.input.run_input import keyset_from_paused_state
from prefect.testing.utilities import prefect_test_harness

from demo import fingerprint, guard_local_api, TICKET, TARGET, verify_ticket


async def run_case(client, scenario, approval, expected):
    label = "demo-" + str(uuid4())
    job = asyncio.create_task(verify_ticket(label, scenario, pause_seconds=40))
    try:
        for _ in range(120):
            runs = await client.read_flow_runs(
                flow_run_filter=FlowRunFilter(name=FlowRunFilterName(any_=[label]))
            )
            if job.done():
                raise RuntimeError(f"Flow left pause early: {await job}")
            if runs and runs[0].state and runs[0].state.is_paused():
                key = keyset_from_paused_state(runs[0].state)['schema']
                try:
                    schema = json.loads(await client.read_flow_run_input(runs[0].id, key))
                except HTTPStatusError as err:
                    if err.response.status_code != 404:
                        raise
                else:
                    if not {'decision', 'intent_sha256'} <= schema['properties'].keys():
                        raise RuntimeError('Expected typed schema for approval')
                    break
            await asyncio.sleep(.2)
        else:
            raise TimeoutError("No paused flow found")
        d = fingerprint({"ticket": TICKET, "expected_version": 0, "target": TARGET,
                         "operation": label})
        decision = "deny" if approval == "deny" else "approve"
        submitted = "0"*64 if approval == "wrong_scope" else d
        result = await client.resume_flow_run(runs[0].id,
            run_input={"decision": decision, "intent_sha256": submitted})
        if getattr(result.status, "value", None) != "ACCEPT":
            raise RuntimeError(f"Resume refused: {result}")
        report = await asyncio.wait_for(job, timeout=30)
        if report["observation"] != expected:
            raise RuntimeError(f"{scenario}/{approval}: {report}")
        if expected == "NOT_ATTEMPTED" and report["attempt"] != "NOT_ATTEMPTED":
            raise RuntimeError(f"Expected no attempt: {report}")
        if expected != "NOT_ATTEMPTED" and report["attempt"] != "reported_success":
            raise RuntimeError(f"Expected attempt: {report}")
        print(json.dumps({"scenario": scenario, "approval_input": approval, **report}), flush=True)
    finally:
        if not job.done():
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)


async def run():
    guard_local_api()
    async with get_client() as client:
        for case in [("effect", "approve", "OBSERVED_EFFECT"),
                     ("no_effect", "approve", "APPROVED_NO_EFFECT"),
                     ("unreadable", "approve", "UNKNOWN"),
                     ("effect", "deny", "NOT_ATTEMPTED"),
                     ("effect", "wrong_scope", "NOT_ATTEMPTED")]:
            await run_case(client, *case)


if __name__ == "__main__":
    assert __version__ == "3.9.8", __version__
    with prefect_test_harness():
        asyncio.run(run())
