#!/usr/bin/env python3
"""Gate for suites that must run: fail on a missing report, no collected tests, any skipped test, or any failure.

Usage: junit_skip_gate.py REPORT.xml [REPORT.xml ...]
Used by .github/workflows/postgres-integration.yml. Negative controls: tests/test_junit_skip_gate.py.
"""
import os
import sys
import xml.etree.ElementTree as ET


def check(path: str) -> tuple[bool, str]:
    """Return (passed, message) for one JUnit report."""
    name = os.path.basename(path)
    if not os.path.exists(path):
        return False, f"{name}: report missing; the suite did not run"
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        return False, f"{name}: unreadable report ({exc})"
    suites = root.findall(".//testsuite") or [root]
    tests = sum(int(s.get("tests", 0)) for s in suites)
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    failed = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    if tests == 0:
        return False, f"{name}: no tests were collected"
    if failed:
        return False, f"{name}: {failed} failed of {tests}"
    if skipped:
        return False, f"{name}: {skipped} of {tests} tests were skipped (DATABASE_URL or TEST_PG_DSN may be unset)"
    return True, f"{name}: {tests} tests, 0 skipped, 0 failed"


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: junit_skip_gate.py REPORT.xml [...]", file=sys.stderr)
        return 2
    ok = True
    for path in argv:
        passed, message = check(path)
        print(("ok    " if passed else "FAIL  ") + message)
        ok = ok and passed
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
