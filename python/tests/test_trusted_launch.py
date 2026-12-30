"""Regression tests for the trusted Core launcher without Docker installed."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aigov_py.trusted import launch


class TrustedLaunchTests(unittest.TestCase):
    def test_docker_probe_reports_exit_status(self):
        for status in (0, 1):
            with (
                self.subTest(status=status),
                patch.object(
                    launch.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        ["docker", "info"], status
                    ),
                ),
            ):
                self.assertEqual(launch._docker_ok("info"), status == 0)

    def test_missing_docker_is_not_available(self):
        with patch.object(launch.subprocess, "run", side_effect=FileNotFoundError):
            self.assertFalse(launch._docker_ok("info"))
            with self.assertRaisesRegex(RuntimeError, "Docker is not running"):
                launch.start_docker(
                    Path("unused"),
                    18589,
                    "unused",
                    prefix="test",
                    generate=lambda _: {},
                )

    def test_binary_cleanup_without_docker_stops_its_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "core"
            launch.prepare_state_dir(state)
            (state / "state.json").write_text(
                json.dumps({"prefix": "test", "pid": 12345, "mode": "binary"}),
                encoding="utf-8",
            )
            with (
                patch.object(launch.subprocess, "run", side_effect=FileNotFoundError),
                patch.object(launch.os, "kill") as kill,
            ):
                removed = launch.stop(state, prefix="test")
            kill.assert_called_once_with(12345, 15)
            self.assertIn("process 12345", removed)
            self.assertFalse(state.exists())

    def test_missing_docker_does_not_remove_unmarked_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            file = state / "unrelated.txt"
            file.write_text("unchanged", encoding="utf-8")
            with (
                patch.object(launch.subprocess, "run", side_effect=FileNotFoundError),
                patch.object(launch.os, "kill") as kill,
            ):
                self.assertEqual(launch.stop(state, prefix="test"), [])
            kill.assert_not_called()
            self.assertEqual(file.read_text(encoding="utf-8"), "unchanged")
