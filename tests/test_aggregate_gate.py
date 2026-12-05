"""Negative controls for the consolidated required checks.

The decision logic is the run: block of each aggregate job in the workflows, not a copy. Each test extracts that block, runs it with
bash and a crafted needs context (the JSON GitHub passes as toJSON(needs)), and checks the exit code. Every state other than an exact
'success' for every expected job must fail the aggregate. A second group checks that each aggregate depends on exactly the jobs it
claims, runs with if: always(), and passes the same expected list.
"""

import json
import os
import pathlib
import shutil
import subprocess
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]

EXPECT = ["changes", "reports_present", "report_gate", "report_content", "make_verify", "evidence_pack", "upload_evidence_packs"]
AGGREGATES = [
    ("compliance.yml", "compliance-gate", EXPECT),
    ("agent-reference.yml", "integration-gate", ["in-process", "core-service", "customer-pilot", "crash-consistency", "sdk-wheel"]),
    ("supply-chain-audit.yml", "supply-chain-gate-a", ["dependabot-config", "cargo-audit", "pip-audit"]),
    ("security-scan.yml", "supply-chain-gate-b", ["secret-scan", "dependency-scan"]),
]


def _workflow(name):
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def _gate_block(name, job_id):
    job = _workflow(name)["jobs"][job_id]
    return next(s["run"] for s in job["steps"] if "run" in s and "NEEDS" in str(s.get("env", {})))


def _run_gate(name, job_id, expect, needs_text):
    env = {**os.environ, "NEEDS": needs_text, "EXPECT": ",".join(expect)}
    return subprocess.run(["bash", "-c", _gate_block(name, job_id)], env=env, capture_output=True, text=True).returncode


@unittest.skipUnless(shutil.which("jq"), "jq is required to run the gate block (it is preinstalled on the CI runner)")
class DecisionNegativeControls(unittest.TestCase):
    def _results(self, **over):
        base = {j: "success" for j in EXPECT}
        base.update(over)
        return json.dumps({k: {"result": v} for k, v in base.items()})

    def test_all_success_passes(self):
        self.assertEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, self._results()), 0)

    def test_every_non_success_state_fails(self):
        for state in ("failure", "cancelled", "skipped", "timed_out", "neutral", "", "SUCCESS", "unknown"):
            with self.subTest(state=state):
                self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, self._results(report_gate=state)), 0)

    def test_missing_job_fails(self):
        needs = {j: {"result": "success"} for j in EXPECT if j != "evidence_pack"}
        self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, json.dumps(needs)), 0)

    def test_empty_needs_fails(self):
        self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, "{}"), 0)

    def test_entry_without_result_fails(self):
        needs = {j: {"result": "success"} for j in EXPECT}
        needs["changes"] = {}
        self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, json.dumps(needs)), 0)

    def test_malformed_or_wrong_shape_fails(self):
        for bad in ("not json", "[]", "\"success\"", "null"):
            with self.subTest(bad=bad):
                self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", EXPECT, bad), 0)

    def test_empty_expectation_never_passes(self):
        self.assertNotEqual(_run_gate("compliance.yml", "compliance-gate", [], self._results()), 0)


class AggregateConfigNegativeControls(unittest.TestCase):
    def test_each_aggregate_depends_on_exactly_its_expected_jobs(self):
        for name, job_id, expect in AGGREGATES:
            with self.subTest(workflow=name):
                jobs = _workflow(name)["jobs"]
                self.assertIn(job_id, jobs, f"{name} has no aggregate job {job_id}")
                needs = jobs[job_id].get("needs")
                needs = [needs] if isinstance(needs, str) else list(needs or [])
                extra = ["scope"] if job_id == "integration-gate" else []  # the change scope is a dependency, not a covered job
                self.assertEqual(sorted(needs), sorted(expect + extra), "needs must equal the expected jobs (no drift)")

    def test_each_aggregate_runs_always_and_receives_needs_and_expectation(self):
        for name, job_id, expect in AGGREGATES:
            with self.subTest(workflow=name):
                job = _workflow(name)["jobs"][job_id]
                self.assertIn("always()", str(job.get("if", "")), "the aggregate must run even when a needed job fails")
                step = next(s for s in job["steps"] if "run" in s and "NEEDS" in str(s.get("env", {})))
                self.assertEqual(step["env"]["EXPECT"], ",".join(expect), "the expectation must match the needs exactly")
                self.assertIn("toJSON(needs)", str(step["env"]["NEEDS"]))

    def test_compliance_has_no_path_filter(self):
        wf = _workflow("compliance.yml")
        on = wf.get(True) or wf.get("on")
        self.assertNotIn("paths", on["pull_request"], "a path filter leaves required checks Expected on other changes")


if __name__ == "__main__":
    unittest.main()
