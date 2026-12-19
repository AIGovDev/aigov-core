"""Portable entry-point tests; no vendor API calls."""
import asyncio
import importlib.util
import json
import subprocess
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parent


def fixture(path):
    return json.loads((ROOT / path).read_text())


def run_observer(*args, payload):
    return subprocess.run(
        [sys.executable, str(ROOT / "observer.py"), *args], cwd=ROOT,
        input=json.dumps(payload), capture_output=True, text=True,
    )


def read(*args, payload):
    result = run_observer(*args, payload=payload)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class ExpansionTests(unittest.TestCase):
    def test_argocd_readonly_and_mismatch(self):
        manifest = list(yaml.safe_load_all((ROOT / "argocd/postsync.yml").read_text()))
        role = next(x for x in manifest if x["kind"] == "Role")
        self.assertEqual(role["rules"], [{
            "apiGroups": ["argoproj.io"], "resources": ["applications"],
            "resourceNames": ["aigov-fixture"], "verbs": ["get"],
        }])
        job = next(x for x in manifest if x["kind"] == "Job")
        self.assertEqual(job["metadata"]["annotations"]["argocd.argoproj.io/hook"], "PostSync")
        sample = fixture("argocd/application.json")
        self.assertEqual(read("argo", "-", payload=sample)["revision"], "abcdef0123456789")
        sample["status"]["sync"]["revision"] = "different"
        self.assertEqual(read("argo", "-", payload=sample)["observation"], "UNKNOWN")

    def test_flux_known_unmapped_conflicting(self):
        sample = fixture("flux/event.json")
        path = "flux/release-map.json"
        report = read("flux", "-", path, payload=sample)
        self.assertEqual(report["release_id"], "sandbox-release-0042")
        self.assertTrue(report["unverified"])
        sample["metadata"]["revision"] = "other"
        self.assertEqual(read("flux", "-", path, payload=sample)["reason"],
                         "missing_or_conflicting_revision")
        sample["metadata"] = {"revision": "new"}
        self.assertEqual(read("flux", "-", path, payload=sample)["reason"], "unmapped_revision")

    def test_backstage_fixture_renders_and_smokes(self):
        template = yaml.safe_load((ROOT / "backstage/template.yaml").read_text())
        self.assertEqual([x["action"] for x in template["spec"]["steps"]],
                         ["fetch:template", "publish:gitlab"])
        self.assertEqual(template["spec"]["steps"][1]["input"]["repoVisibility"], "private")
        with tempfile.TemporaryDirectory() as work:
            for name in ("aigov.tool-policy.yaml", "test_policy.py"):
                src = (ROOT / "backstage/skeleton" / name).read_text()
                for key, value in (("name", "fixture-service"), ("owner", "platform-team")):
                    src = src.replace("$" + "{{ values." + key + " }}", value)
                (Path(work) / name).write_text(src)
            cmd = [sys.executable, "test_policy.py"]
            self.assertEqual(subprocess.run(cmd, cwd=work, capture_output=True).returncode, 0)
            p = Path(work) / "aigov.tool-policy.yaml"
            p.write_text(p.read_text().replace("owner: platform-team", 'owner: ""'))
            self.assertNotEqual(subprocess.run(cmd, cwd=work, capture_output=True).returncode, 0)

    def test_litellm_callback_allowlist_only(self):
        base = types.ModuleType("litellm.integrations.custom_logger")
        base.CustomLogger = object
        spec = importlib.util.spec_from_file_location("callback", ROOT / "litellm/aigov_callback.py")
        with patch.dict(sys.modules, {"litellm.integrations.custom_logger": base}):
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        trace = []
        cb = mod.AIGovMetadataCallback(trace.append)
        candidate = {"model": "openai/synthetic", "litellm_call_id": "test-42",
                     "messages": [{"content": "PRIVATE"}], "api_key": "PRIVATE"}
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        cb.log_success_event(candidate, {"text": "PRIVATE"}, now, now)
        asyncio.run(cb.async_log_success_event(candidate, {"text": "PRIVATE"}, now, now))
        self.assertEqual(trace[0], {"model":"openai/synthetic","request_id":"test-42",
                                    "time_utc":"2026-12-18T00:00:00+00:00"})
        self.assertEqual(trace[0], trace[1])
        candidate["litellm_call_id"] = "bad\ninjected"
        cb.log_success_event(candidate, None, now, now)
        self.assertEqual(len(trace), 2)

    def test_servicenow_unique_binding(self):
        sample = fixture("servicenow/change.fixture.json")
        mapping = read("servicenow", "-", "CHG0000042", payload=sample)
        self.assertEqual(mapping["observation"], "REFERENCE_ONLY")
        self.assertIn("sysparm_query=number%3DCHG0000042", mapping["table_query"])
        sample["table_response"]["result"] *= 2
        self.assertNotEqual(run_observer("servicenow", "-", "CHG0000042", payload=sample).returncode, 0)
        self.assertNotEqual(run_observer("servicenow", "-", "CHG0000042^ORx", payload=sample).returncode, 0)

    def test_jira_serialized_retry_and_conflict(self):
        sample = fixture("jira/issue.fixture.json")
        artifact = "jira/evidence.fixture.json"
        plan = read("jira", "-", artifact, payload=sample)
        self.assertEqual(plan["action"], "UPLOAD_ONCE")
        sample["attachments"] = [{"filename": plan["filename"], "sha256": plan["sha256"]}]
        self.assertEqual(read("jira", "-", artifact, payload=sample)["action"], "ALREADY_PRESENT")
        sample["attachments"][0]["sha256"] = "a" * 64
        self.assertEqual(read("jira", "-", artifact, payload=sample)["action"], "CONFLICT")

    def test_camunda_structure_and_worker(self):
        model = ET.parse(ROOT / "camunda/approval-and-observation.bpmn")
        ns = {"b": "http://www.omg.org/spec/BPMN/20100524/MODEL",
              "z": "http://camunda.org/schema/zeebe/1.0"}
        self.assertIsNotNone(model.find(".//b:userTask[@id='Approve']", ns))
        self.assertEqual(model.find(".//b:exclusiveGateway", ns).get("default"), "F_Deny")
        human = model.find(".//b:userTask[@id='Approve']", ns)
        worker = model.find(".//b:serviceTask[@id='Observe']", ns)
        self.assertEqual(human.find(".//z:input", ns).get("source"), "= null")
        self.assertEqual(human.find(".//z:output", ns).get("target"), "approval")
        self.assertEqual(worker.find(".//z:output", ns).get("target"), "verification_result")
        for value, expected in (("resolved", "OBSERVED_RESOLVED"),
                                ("pending", "OBSERVED_PENDING"), (None, "UNKNOWN")):
            result = subprocess.run(
                [sys.executable, str(ROOT / "camunda/worker_fixture.py")],
                input=json.dumps({"readback": value}), capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(result.stdout)["observation"], expected)


if __name__ == "__main__":
    unittest.main()
