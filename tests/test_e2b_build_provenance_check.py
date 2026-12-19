from __future__ import annotations

import unittest
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.staging.e2b_build_provenance_check import (
    compare_build_provenance,
    fetch_creation_events,
)


def event(
    *,
    sandbox_id: str = "sbx-1",
    build_id: str | None = "build-approved",
    execution_id: str = "exec-1",
    event_type: str = "sandbox.lifecycle.created",
) -> dict:
    result = {
        "id": "event-1",
        "type": event_type,
        "sandboxId": sandbox_id,
        "sandboxExecutionId": execution_id,
        "sandboxBuildId": build_id,
        "timestamp": "2026-12-17T00:00:00Z",
    }
    if build_id is None:
        result.pop("sandboxBuildId")
    return result


class BuildProvenanceTests(unittest.TestCase):
    def test_api_request_is_authenticated_read_only_get(self) -> None:
        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def read(self):
                return b'[{"id":"event-1"}]'

        with patch(
            "scripts.staging.e2b_build_provenance_check.urlopen",
            return_value=FakeResponse(),
        ) as open_url:
            payload = fetch_creation_events("secret-for-test", "sbx-1")

        request = open_url.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("X-api-key"), "secret-for-test")
        self.assertIn("sandbox.lifecycle.created", request.full_url)
        self.assertEqual(payload, [{"id": "event-1"}])

    def test_exact_build_match_passes(self) -> None:
        result = compare_build_provenance([event()], "sbx-1", "build-approved")
        self.assertEqual(result["result"], "passed")
        self.assertEqual(result["observed_build_id"], "build-approved")
        self.assertTrue(result["read_only"])

    def test_mismatch_fails(self) -> None:
        result = compare_build_provenance([event(build_id="build-other")], "sbx-1", "build-approved")
        self.assertEqual(result["result"], "failed")
        self.assertIn("does not match", result["reason"])

    def test_no_creation_event_fails_closed(self) -> None:
        result = compare_build_provenance(
            [event(event_type="sandbox.lifecycle.resumed")], "sbx-1", "build-approved"
        )
        self.assertEqual(result["result"], "failed")

    def test_different_sandbox_is_ignored(self) -> None:
        result = compare_build_provenance([event(sandbox_id="sbx-other")], "sbx-1", "build-approved")
        self.assertEqual(result["result"], "failed")

    def test_execution_id_disambiguates_creation_events(self) -> None:
        events = [event(execution_id="exec-old"), event(execution_id="exec-current")]
        result = compare_build_provenance(events, "sbx-1", "build-approved", "exec-current")
        self.assertEqual(result["result"], "passed")
        self.assertEqual(result["sandbox_execution_id"], "exec-current")

    def test_multiple_creation_events_without_execution_id_fail_closed(self) -> None:
        result = compare_build_provenance(
            [event(execution_id="exec-old"), event(execution_id="exec-current")],
            "sbx-1",
            "build-approved",
        )
        self.assertEqual(result["result"], "failed")
        self.assertIn("multiple matching", result["reason"])

    def test_missing_build_id_fails_closed(self) -> None:
        result = compare_build_provenance([event(build_id=None)], "sbx-1", "build-approved")
        self.assertEqual(result["result"], "failed")
        self.assertIn("no sandboxBuildId", result["reason"])


if __name__ == "__main__":
    unittest.main()
