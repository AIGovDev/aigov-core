"""SQLite evidence with the demo's real flow/task bodies and an in-process approver.

Run beside demo.py with the pinned Prefect dependency: python -B -m unittest test_intent_readback
"""

import sqlite3
import unittest
from contextlib import closing
from unittest.mock import AsyncMock, patch

from prefect.settings import PREFECT_API_URL, temporary_settings

import demo


def approval_for(target, operation):
    intent = {"ticket": demo.TICKET, "expected_version": 0, "target": target, "operation": operation}
    return demo.Approval(decision="approve", intent_sha256=demo.fingerprint(intent))


class IntentReadback(unittest.IsolatedAsyncioTestCase):
    async def run_fixture(self, scenario, target, approval):
        rows = []

        def observe(path, operation):
            # Inspect committed state independently of the executor's return value.
            try:
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                    row = db.execute(
                        "SELECT status, version, operation FROM tickets WHERE id=?", (demo.TICKET,)
                    ).fetchone()
            except sqlite3.Error:
                row = None
            rows.append(row)
            return observer(path, operation)

        observer = demo.observe_read_only.fn
        with (
            temporary_settings({PREFECT_API_URL: "http://127.0.0.1:4200/api"}),
            patch.object(demo, "TARGET", target),
            patch.object(demo, "get_run_logger"),
            patch.object(demo, "pause_flow_run", AsyncMock(return_value=approval)),
            patch.object(demo, "attempt_update", wraps=demo.attempt_update.fn) as attempt,
            patch.object(demo, "observe_read_only", observe),
        ):
            report = await demo.verify_ticket.fn("op-1", scenario)
        return report, rows, attempt.call_count

    async def test_reported_success_does_not_establish_the_approved_outcome(self):
        # Same unchanged row and observation in the last two cases, different approved targets.
        old = ("open", 0, None)
        updated = ("resolved", 1, "op-1")
        cases = (
            ("effect", "resolved", updated, "OBSERVED_EFFECT", True),
            ("unreadable", "resolved", None, "UNKNOWN", None),
            ("no_effect", "resolved", old, "APPROVED_NO_EFFECT", False),
            ("no_effect", "open", old, "APPROVED_NO_EFFECT", True),
        )
        for scenario, target, expected_row, outcome, met in cases:
            with self.subTest(scenario=scenario, target=target):
                report, rows, attempts = await self.run_fixture(
                    scenario, target, approval_for(target, "op-1")
                )
                self.assertEqual(attempts, 1)
                self.assertEqual(report["approval"], "APPROVED_INTENT")
                self.assertEqual(report["attempt"], "reported_success")
                self.assertEqual(report["observation"], outcome)
                self.assertEqual(rows, [expected_row])
                observed = rows[0]
                self.assertIs(None if observed is None else observed[0] == target, met)

    async def test_changed_target_or_operation_requires_another_approval(self):
        for approval in (approval_for("open", "op-1"), approval_for("resolved", "op-2")):
            with self.subTest(digest=approval.intent_sha256):
                report, rows, attempts = await self.run_fixture("effect", "resolved", approval)
                self.assertEqual(report["approval"], "DENIED_OR_MISMATCHED")
                self.assertEqual(report["attempt"], "NOT_ATTEMPTED")
                self.assertEqual(report["observation"], "NOT_ATTEMPTED")
                self.assertEqual((attempts, rows), (0, []))


if __name__ == "__main__":
    unittest.main()
