"""Negative controls for the PostgreSQL skip gate: each failure mode must fail the gate, and a clean report must pass."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "ci" / "junit_skip_gate.py"
sys.path.insert(0, str(GATE.parent))
import junit_skip_gate as gate  # noqa: E402


def report(directory, body):
    path = pathlib.Path(directory) / "report.xml"
    path.write_text(body, encoding="utf-8")
    return str(path)


CLEAN = '<testsuites><testsuite name="s" tests="3" skipped="0" failures="0" errors="0"><testcase name="a"/></testsuite></testsuites>'


class GateNegativeControls(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def test_clean_report_passes(self):
        self.assertTrue(gate.check(report(self.dir, CLEAN))[0])

    def test_missing_report_fails(self):
        self.assertFalse(gate.check(os.path.join(self.dir, "absent.xml"))[0])

    def test_unreadable_report_fails(self):
        self.assertFalse(gate.check(report(self.dir, "<testsuite tests='3'"))[0])

    def test_no_collected_tests_fails(self):
        self.assertFalse(gate.check(report(self.dir, '<testsuite tests="0" skipped="0" failures="0" errors="0"/>'))[0])

    def test_any_skipped_test_fails(self):
        body = '<testsuite tests="3" skipped="1" failures="0" errors="0"/>'
        passed, message = gate.check(report(self.dir, body))
        self.assertFalse(passed)
        self.assertIn("skipped", message)

    def test_any_failure_fails(self):
        self.assertFalse(gate.check(report(self.dir, '<testsuite tests="3" skipped="0" failures="1" errors="0"/>'))[0])

    def test_any_error_fails(self):
        self.assertFalse(gate.check(report(self.dir, '<testsuite tests="3" skipped="0" failures="0" errors="1"/>'))[0])

    def test_cli_exit_status_reflects_every_report(self):
        good = report(self.dir, CLEAN)
        bad_dir = tempfile.mkdtemp(dir=self.dir)
        bad = report(bad_dir, '<testsuite tests="3" skipped="2" failures="0" errors="0"/>')
        self.assertEqual(subprocess.run([sys.executable, str(GATE), good]).returncode, 0)
        self.assertEqual(subprocess.run([sys.executable, str(GATE), good, bad]).returncode, 1)


if __name__ == "__main__":
    unittest.main()
