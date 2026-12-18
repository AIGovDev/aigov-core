"""Integration tests call the actual CLI and pinned Core verification entry point."""
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
TRUST = FIXTURES / "trust-both.json"


class InteropTest(unittest.TestCase):
    def run_cli(self, *args, status=0, json_result=True):
        result = subprocess.run([sys.executable, "-B", str(HERE / "interop.py"),
                                 *map(str, args)], capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stderr)
        if json_result:
            return json.loads(result.stdout or result.stderr)
        return result

    def test_validate_separates_shape_and_authenticity(self):
        obj = self.run_cli("validate", FIXTURES / "export-1.json")
        self.assertEqual(obj, {"shape_valid": True, "verified": False})

    def test_diff_signed_fields(self):
        result = self.run_cli("diff", FIXTURES / "export-1.json", FIXTURES / "export-2.json", "--trust", TRUST)
        self.assertEqual(result["policy_version"], {"before": "policy-1", "after": "policy-2"})
        self.assertNotIn("environment", result)

    def test_signed_csv_and_change_id(self):
        result = self.run_cli("csv", FIXTURES / "batch.jsonl", "--trust", TRUST,
                              "--inventory", FIXTURES / "inventory.json", json_result=False)
        self.assertEqual([x["change_id"] for x in csv.DictReader(io.StringIO(result.stdout))],
                         ["CHG-001", "CHG-002"])

    def test_invalid_batch_produces_no_csv(self):
        with tempfile.TemporaryDirectory() as work:
            row = self.changed_export()
            input_path = Path(work) / "mixed.jsonl"
            input_path.write_text((FIXTURES / "batch.jsonl").read_text() + json.dumps(row) + "\n")
            result = self.run_cli("csv", input_path, "--trust", TRUST, status=1, json_result=False)
            self.assertEqual(result.stdout, "")
            self.assertEqual(json.loads(result.stderr)["errors"][0],
                             {"code": "SIGNED_EVIDENCE_REJECTED", "line": 3,
                              "reason": "Core rejected signature, integrity or key lifecycle."})

    def test_all_bad_jsonl_lines_are_reported(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "errors.jsonl"
            path.write_bytes(b'{"x":1,"x":2}\n\n\xff\n')
            result = self.run_cli("validate-jsonl", path, status=1)
            self.assertEqual([row["line"] for row in result["errors"]], [1, 2, 3])
            self.assertTrue(all(row["code"] == "INVALID_JSON" for row in result["errors"]))

    def test_rotation_disables_old_key_for_live_verification(self):
        trust_new = FIXTURES / "trust-new-only.json"
        old = self.run_cli("record", FIXTURES / "export-1.json", "synthetic-release-1-e1",
                           "--trust", trust_new, status=1)
        self.assertEqual(old["errors"][0]["code"], "SIGNED_EVIDENCE_REJECTED")
        new = self.run_cli("record", FIXTURES / "export-2.json", "synthetic-release-2-e1",
                           "--trust", trust_new)
        self.assertTrue(new["complete_envelope_verified"])
        self.assertFalse(new["standalone_proof"])

    def test_unknown_issuer_is_distinct_from_missing_input(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "other.json"
            anchor = json.loads(TRUST.read_text())
            anchor[0]["issuer_id"] = "different-configured-issuer"
            path.write_text(json.dumps(anchor))
            result = self.run_cli("record", FIXTURES / "export-1.json", "synthetic-release-1-e1",
                                  "--trust", path, status=1)
        self.assertEqual(result["errors"][0]["code"], "UNKNOWN_ISSUER")
        missing = self.run_cli("validate", FIXTURES / "absent.json", status=1)
        self.assertEqual(missing["errors"][0]["code"], "INPUT_UNAVAILABLE")

    def test_record_cannot_verify_tampered_envelope(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "altered.json"
            path.write_text(json.dumps(self.changed_export()))
            result = self.run_cli("record", path, "synthetic-release-1-e1", "--trust", TRUST, status=1)
        self.assertEqual(result["errors"][0]["code"], "SIGNED_EVIDENCE_REJECTED")

    def test_month_flags_expected_release_without_evidence(self):
        result = self.run_cli("month", FIXTURES / "batch.jsonl", "2026-01",
                              "--inventory", FIXTURES / "inventory.json", "--trust", TRUST, status=1)
        self.assertEqual((result["expected"], result["verified"]), (3, 2))
        self.assertEqual(result["missing"][0]["change_id"], "CHG-003")

    def test_month_reports_all_missing_for_an_explicitly_empty_batch(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "empty.jsonl"
            path.touch()
            result = self.run_cli("month", path, "2026-01",
                                  "--inventory", FIXTURES / "inventory.json", "--trust", TRUST, status=1)
            self.assertEqual((result["expected"], result["verified"]), (3, 0))
            self.assertEqual([x["change_id"] for x in result["missing"]],
                             ["CHG-001", "CHG-002", "CHG-003"])
            path.write_bytes(b"\n")
            result = self.run_cli("month", path, "2026-01",
                                  "--inventory", FIXTURES / "inventory.json", "--trust", TRUST, status=1)
            self.assertEqual(result["errors"][0]["code"], "INVALID_JSON")
            self.assertEqual(result["errors"][0]["line"], 1)

    def test_formula_like_external_change_id_remains_text(self):
        with tempfile.TemporaryDirectory() as work:
            inventory = Path(work) / "inventory.json"
            inventory.write_text(json.dumps([{"run_id": "synthetic-release-1",
                                               "change_id": "=SUM(1,2)", "month": "2026-01"}]))
            result = self.run_cli("csv", FIXTURES / "batch.jsonl", "--trust", TRUST,
                                  "--inventory", inventory, json_result=False)
        self.assertEqual(next(csv.DictReader(io.StringIO(result.stdout)))["change_id"], "'=SUM(1,2)")

    @staticmethod
    def changed_export():
        row = json.loads((FIXTURES / "export-1.json").read_text())
        row["decision"]["verdict"] = "VERIFIED"
        return row


if __name__ == "__main__":
    unittest.main()
