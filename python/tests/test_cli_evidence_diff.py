"""Call the installed console entrypoint against genuine signed examples."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(os.environ.get("AIGOV_TEST_REPO_ROOT", Path(__file__).resolve().parents[2]))
FIXTURES = ROOT / "examples/evidence-interoperability/fixtures"
BEFORE, AFTER = FIXTURES / "export-1.json", FIXTURES / "export-2.json"
TRUST = (FIXTURES / "trust-both.json").read_text()


class EvidenceDiffCliTest(unittest.TestCase):
    def run_diff(self, before=BEFORE, after=AFTER, *, trust=TRUST, **kwargs):
        env = {**os.environ, "AIGOV_POLICY_TRUST_ED25519_JSON": trust}
        return subprocess.run(
            [str(Path(sys.executable).parent / "aigov"), "evidence", "diff",
             str(before), str(after), *kwargs.get("options", ())],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )

    def test_signed_changes_only(self):
        actual = self.run_diff()
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertEqual(json.loads(actual.stdout), {
            "run_id": {"before": "synthetic-release-1", "after": "synthetic-release-2"},
            "policy_version": {"before": "policy-1", "after": "policy-2"},
            "decision_verdict": {"before": "BLOCKED", "after": "VERIFIED"},
        })

    def test_same_authenticated_fields_yield_empty_object(self):
        result = self.run_diff(after=BEFORE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {})

    def test_modified_export_fails_without_partial_diff(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "modified.json"
            value = json.loads(AFTER.read_text())
            value["decision"]["verdict"] = "BLOCKED"
            path.write_text(json.dumps(value))
            actual = self.run_diff(after=path)
        self.assertEqual(actual.returncode, 1)
        self.assertEqual(actual.stdout, "")
        self.assertIn("after export could not be verified", actual.stderr)

    def test_ambiguous_json_does_not_pass_even_when_last_values_match(self):
        with tempfile.TemporaryDirectory() as work:
            altered = Path(work) / "duplicate.json"
            altered.write_text(AFTER.read_text().replace("{", '{"policy_version":"policy-2",', 1))
            result = self.run_diff(after=altered)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")

    def test_missing_trust_or_wrong_key_is_rejected(self):
        missing = self.run_diff(trust="")
        self.assertEqual(missing.returncode, 4)
        self.assertEqual(missing.stdout, "")
        wrong = self.run_diff(trust=(FIXTURES / "trust-new-only.json").read_text())
        self.assertEqual(wrong.returncode, 1)
        self.assertEqual(wrong.stdout, "")

    def test_explicit_external_trust_overrides_environment(self):
        actual = self.run_diff(trust="", options=("--trust-json", TRUST))
        self.assertEqual(actual.returncode, 0, actual.stderr)


if __name__ == "__main__":
    unittest.main()
