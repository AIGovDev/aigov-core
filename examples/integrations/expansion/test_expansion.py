"""Portable entry-point tests; no vendor API calls."""
import asyncio
import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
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


FLUX_SOURCE = "Kustomization/flux-system/aigov-fixture"
FLUX_REVISION = "main@sha1:abcdef0123456789"
FLUX_REVISION_KEY = "kustomize.toolkit.fluxcd.io/revision"
FLUX_MAP = "flux/release-map.json"
NOT_SUCCESSFUL = {"observation": "UNKNOWN", "reason": "not_a_successful_reconciliation"}
NO_REVISION = {"observation": "UNKNOWN", "reason": "missing_or_conflicting_revision"}
NO_SOURCE = {"observation": "UNKNOWN", "reason": "unrecognized_source"}
CORRELATED = {
    "observation": "CONTROLLER_EVENT_CORRELATED",
    "source": FLUX_SOURCE,
    "revision": FLUX_REVISION,
    "release_id": "sandbox-release-0042",
    "unverified": ["deployed image digest", "application state", "signer identity"],
}
NOT_OBJECTS = (None, [], "text", 7, True)


def success_event(**changes):
    return {
        "involvedObject": {"kind": "Kustomization", "namespace": "flux-system",
                           "name": "aigov-fixture"},
        "metadata": {FLUX_REVISION_KEY: FLUX_REVISION},
        "severity": "info",
        "reason": "ReconciliationSucceeded",
        "action": "Reconcile",
        "reportingController": "kustomize-controller",
        **changes,
    }


def post_events(*events):
    spec = importlib.util.spec_from_file_location("receiver", ROOT / "flux/live/receiver.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    server = HTTPServer(("127.0.0.1", 0), module.Receiver)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    statuses = []
    try:
        for event in events:
            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}/events",
                data=json.dumps(event).encode(),
            )
            with opener.open(request, timeout=5) as response:
                statuses.append(response.status)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    return statuses


def record_posted(*events):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        statuses = post_events(*events)
    return statuses, out.getvalue().splitlines()


class FluxMatchRuleTests(unittest.TestCase):
    def observe(self, event):
        return read("flux", "-", FLUX_MAP, payload=event)

    def test_flux_success_p1_1_committed_fixture(self):
        report = read("flux", "flux/event.json", FLUX_MAP, payload=None)
        self.assertEqual(report.get("observation"), "CONTROLLER_EVENT_CORRELATED", report)
        self.assertEqual(report.get("release_id"), "sandbox-release-0042", report)

    def test_flux_success_p1_2_unverified_claims(self):
        report = read("flux", "flux/event.json", FLUX_MAP, payload=None)
        self.assertEqual(report.get("unverified"),
                         ["deployed image digest", "application state", "signer identity"])

    def test_flux_success_p1_3_id_from_map(self):
        releases = {
            FLUX_SOURCE: {FLUX_REVISION: "other-release-7"},
            "Kustomization/flux-system/second": {FLUX_REVISION: "sandbox-release-0042"},
        }
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "map.json"
            path.write_text(json.dumps(releases))
            report = read("flux", "flux/event.json", str(path), payload=None)
        self.assertEqual(report, {**CORRELATED, "release_id": "other-release-7"})

    def test_flux_unfinished_p2_1_rejected_events(self):
        cases = (
            {"reason": "ReconciliationFailed", "severity": "error"},
            {"reason": "Progressing"},
            {"reason": "DependencyNotReady"},
            {"reason": "HealthCheckCanceled"},
            {"severity": "error"},
            {"reportingController": "helm-controller"},
            {"action": "Finalize"},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.observe(success_event(**changes)), NOT_SUCCESSFUL)

    def test_flux_unfinished_p2_2_missing_fields(self):
        for field in ("severity", "reason", "action", "reportingController"):
            with self.subTest(field=field):
                event = success_event()
                del event[field]
                self.assertEqual(self.observe(event), NOT_SUCCESSFUL)

    def test_flux_unfinished_source_is_checked_before_success_fields(self):
        event = success_event(reason="ReconciliationFailed", involvedObject={})
        self.assertEqual(self.observe(event), NO_SOURCE)

    def test_flux_unfinished_success_fields_are_checked_before_revision(self):
        event = success_event(reason="ReconciliationFailed", metadata={})
        self.assertEqual(self.observe(event), NOT_SUCCESSFUL)

    def test_flux_shape_p3_1_members_not_objects(self):
        for field, expected in (("metadata", NO_REVISION), ("involvedObject", NO_SOURCE)):
            for value in NOT_OBJECTS:
                with self.subTest(field=field, value=value):
                    result = run_observer("flux", "-", FLUX_MAP,
                                          payload=success_event(**{field: value}))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), expected)

    def test_flux_shape_p3_2_event_not_object(self):
        for event in ([], "text", 7, True, None):
            with self.subTest(event=event):
                result = run_observer("flux", "-", FLUX_MAP, payload=event)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), NO_SOURCE)

    def test_flux_shape_p3_3_not_json(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "observer.py"), "flux", "-", FLUX_MAP], cwd=ROOT,
            input="not json", capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "")

    def test_flux_shape_unusable_second_revision(self):
        for value in (None, "", 7, True, ["text"], {"text": 1}):
            with self.subTest(value=value):
                event = success_event(metadata={FLUX_REVISION_KEY: FLUX_REVISION,
                                                "revision": value})
                self.assertEqual(self.observe(event), NO_REVISION)

    def test_flux_recorder_keeps_unusable_revision_as_null(self):
        for value in ("a" * 257, None, "", 7, True, ["text"], {"text": 1}):
            with self.subTest(value=value):
                _, lines = record_posted(success_event(
                    metadata={FLUX_REVISION_KEY: FLUX_REVISION, "revision": value}))
                self.assertEqual(json.loads(lines[0])["metadata"],
                                 {FLUX_REVISION_KEY: FLUX_REVISION, "revision": None})
                self.assertEqual(self.observe(json.loads(lines[0])), NO_REVISION)

    def test_flux_recorder_keeps_longest_allowed_revision(self):
        _, lines = record_posted(success_event(metadata={"revision": "a" * 256}))
        self.assertEqual(json.loads(lines[0])["metadata"], {"revision": "a" * 256})

    def test_flux_recorder_p4_1_keeps_rule_fields(self):
        statuses, lines = record_posted(success_event())
        self.assertEqual(statuses, [202])
        self.assertEqual([json.loads(line) for line in lines], [success_event()])

    def test_flux_recorder_p4_1_flushes_line_before_response(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "stdout"
            with path.open("w") as stdout, contextlib.redirect_stdout(stdout):
                statuses = post_events(success_event())
                recorded = path.read_text()
        self.assertEqual(statuses, [202])
        self.assertEqual([json.loads(line) for line in recorded.splitlines()], [success_event()])

    def test_flux_recorder_p4_2_drops_other_data(self):
        event = success_event(
            message="synthetic message",
            involvedObject={**success_event()["involvedObject"],
                            "apiVersion": "kustomize.toolkit.fluxcd.io/v1", "uid": "synthetic-uid"},
            metadata={FLUX_REVISION_KEY: FLUX_REVISION,
                      "kustomize.toolkit.fluxcd.io/commit_status": "update"},
        )
        _, lines = record_posted(event)
        self.assertEqual([json.loads(line) for line in lines], [success_event()])

    def test_flux_recorder_p4_3_other_values(self):
        events = (
            success_event(reason="DependencyNotReady", action="CheckDependencies"),
            success_event(action="Finalize"),
        )
        _, lines = record_posted(*events)
        recorded = [json.loads(line) for line in lines]
        self.assertEqual(
            [(line.get("reason"), line.get("action")) for line in recorded],
            [("DependencyNotReady", "CheckDependencies"),
             ("ReconciliationSucceeded", "Finalize")],
        )

    def test_flux_recorder_lines_follow_match_rule(self):
        _, lines = record_posted(success_event(), success_event(reason="DependencyNotReady"))
        self.assertEqual([self.observe(json.loads(line)) for line in lines],
                         [CORRELATED, NOT_SUCCESSFUL])

    sha = "0123456789abcdef0123456789abcdef01234567"
    revision = f"main@sha1:{sha}"

    def verify(self, *reasons):
        events = [
            success_event(
                involvedObject={"kind": "Kustomization", "namespace": "flux-system",
                                "name": "aigov-flux-live"},
                metadata={FLUX_REVISION_KEY: self.revision},
                reason=reason,
            )
            for reason in reasons
        ]
        documents = {
            "git.json": {"status": {"artifact": {"revision": self.revision}}},
            "applied.json": {"status": {"lastAppliedRevision": self.revision}},
            "workload.json": {"data": {"fixture": "synthetic-release-fixture"}},
        }
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "expected.sha").write_text(self.sha + "\n")
            for name, document in documents.items():
                (Path(work) / name).write_text(json.dumps(document))
            (Path(work) / "events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in events))
            return subprocess.run(
                [sys.executable, str(ROOT / "flux/live/verify.py"), work],
                capture_output=True, text=True, check=False,
            )

    def test_flux_live_verify_p7_1_progressing_then_success(self):
        result = self.verify("Progressing", "ReconciliationSucceeded")
        self.assertEqual(result.returncode, 0, result.stderr)
        matched = json.loads(result.stdout)["matched"]
        self.assertEqual(matched["release_id"], "synthetic-release-fixture")

    def test_flux_live_verify_p7_2_progressing_only(self):
        result = self.verify("Progressing")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, "", ""))


REPLAY = ROOT / "flux/replay.py"
CORRELATED_EXPECTATION = {
    "observation": "CONTROLLER_EVENT_CORRELATED", "release_id": "sandbox-release-0042",
}
FAILED_EVENT = success_event(reason="ReconciliationFailed", severity="error")


def load_replay():
    spec = importlib.util.spec_from_file_location("replay", REPLAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replay_case(name, event, **expected):
    return {"name": name, "event": event, "expected": expected}


def replay_line(case, result="UNKNOWN", reason=None, as_expected=True):
    return {"case": case, "result": result, "reason": reason, "as_expected": as_expected}


def json_lines(text):
    return [json.loads(line) for line in text.splitlines()]


def run_replay(*args, cwd=ROOT, env=None):
    return subprocess.run(
        [sys.executable, str(REPLAY), *args], cwd=cwd, env=env,
        capture_output=True, text=True, check=False, timeout=60,
    )


def call_main(replay, *cases):
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "cases.json"
        path.write_text(json.dumps(cases))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            returncode = replay.main([str(path)])
    return returncode, json_lines(out.getvalue())


class FluxReplayTests(unittest.TestCase):
    def replay_file(self, *cases):
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "cases.json").write_text(json.dumps(cases))
            result = run_replay("cases.json", cwd=work)
        self.assertEqual(result.stderr, "")
        return result.returncode, json_lines(result.stdout)

    def test_flux_replay_p5_1_committed_cases(self):
        with tempfile.TemporaryDirectory() as work:
            result = run_replay(cwd=work)
        self.assertEqual(json_lines(result.stdout), [
            replay_line("registered-success", "sandbox-release-0042"),
            replay_line("unregistered-source", reason="unmapped_revision"),
            replay_line("unregistered-revision", reason="unmapped_revision"),
            replay_line("reconciliation-failed", reason="not_a_successful_reconciliation"),
            replay_line("progressing", reason="not_a_successful_reconciliation"),
            replay_line("dependency-not-ready", reason="not_a_successful_reconciliation"),
            replay_line("deletion-finalize", reason="not_a_successful_reconciliation"),
            replay_line("missing-reason", reason="not_a_successful_reconciliation"),
            replay_line("missing-action", reason="not_a_successful_reconciliation"),
            replay_line("oversize-conflicting-revision", reason="missing_or_conflicting_revision"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_flux_replay_p5_2_wrong_expectation_fails(self):
        outcome = self.replay_file(
            replay_case("failed", FAILED_EVENT, **CORRELATED_EXPECTATION),
            replay_case("success", success_event(), **CORRELATED_EXPECTATION),
        )
        self.assertEqual(outcome, (1, [
            replay_line("failed", reason="not_a_successful_reconciliation", as_expected=False),
            replay_line("success", "sandbox-release-0042"),
        ]))

    def test_flux_replay_p5_2_empty_list_fails(self):
        self.assertEqual(self.replay_file(), (1, []))

    def test_flux_replay_p5_2_each_expected_field_counts(self):
        returncode, lines = self.replay_file(
            replay_case("observation", FAILED_EVENT, observation="CONTROLLER_EVENT_CORRELATED",
                        reason="not_a_successful_reconciliation"),
            replay_case("reason", FAILED_EVENT, observation="UNKNOWN", reason="unmapped_revision"),
            replay_case("release", success_event(), observation="CONTROLLER_EVENT_CORRELATED",
                        release_id="sandbox-release-9999"),
            replay_case("incomplete", success_event(), observation="CONTROLLER_EVENT_CORRELATED"),
        )
        self.assertEqual(returncode, 1)
        self.assertEqual([line["as_expected"] for line in lines], [False] * 4)

    def test_flux_replay_p5_3_loopback_only_and_closed(self):
        replay = load_replay()
        for raised in (False, True):
            with self.subTest(raised=raised):
                before = set(threading.enumerate())
                with contextlib.suppress(LookupError), replay.recorder() as server:
                    self.addCleanup(server.server_close)
                    self.addCleanup(server.shutdown)
                    host, port = server.server_address
                    serving = set(threading.enumerate()) - before
                    if raised:
                        raise LookupError
                self.assertEqual(host, "127.0.0.1")
                with self.assertRaises(ConnectionRefusedError):
                    socket.create_connection(("127.0.0.1", port), timeout=5).close()
                self.assertTrue(serving)
                for thread in serving:
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())

    def spied_main(self, replay, marker):
        posted, recorded, piped = [], [], []
        real_post = replay.receiver.Receiver.do_POST
        real_record = replay.Recorder.record
        real_run = subprocess.run

        def do_post(handler):
            body = handler.rfile.read(int(handler.headers["Content-Length"]))
            posted.append((handler.path, json.loads(body)))
            stream, handler.rfile = handler.rfile, io.BytesIO(body)
            try:
                real_post(handler)
            finally:
                handler.rfile = stream

        def record(handler, observed):
            passed_on = {**observed, **marker}
            recorded.append(copy.deepcopy(passed_on))
            real_record(handler, passed_on)

        def run(*args, **kwargs):
            piped.append(json.loads(kwargs["input"]))
            return real_run(*args, **kwargs)

        with patch.object(replay.receiver.Receiver, "do_POST", do_post), \
                patch.object(replay.Recorder, "record", record), \
                patch.object(subprocess, "run", run), \
                contextlib.redirect_stdout(io.StringIO()):
            returncode = replay.main([])
        self.assertEqual(returncode, 0)
        return posted, recorded, piped

    def test_flux_replay_p5_4_observer_reads_what_the_recorder_kept(self):
        replay = load_replay()
        events = [case["event"] for case in fixture("flux/replay-cases.json")]
        for marker in ({}, {"marker": "added-by-record"}):
            with self.subTest(marker=marker):
                posted, recorded, piped = self.spied_main(replay, marker)
                self.assertEqual(posted, [("/events", event) for event in events])
                self.assertEqual(len(recorded), 10)
                self.assertEqual(piped, recorded)

    def test_flux_replay_reports_rejected_event_and_continues(self):
        rejected = "recorder_rejected: HTTP Error 400: Bad Request"
        outcome = self.replay_file(
            replay_case("rejected", success_event(involvedObject="text"),
                        observation="UNKNOWN", reason=rejected),
            replay_case("success", success_event(), **CORRELATED_EXPECTATION),
        )
        self.assertEqual(outcome, (1, [
            replay_line("rejected", reason=rejected, as_expected=False),
            replay_line("success", "sandbox-release-0042"),
        ]))

    def test_flux_replay_reports_unanswered_event(self):
        replay = load_replay()

        def hang_up(handler):
            handler.rfile.read(int(handler.headers["Content-Length"]))

        with patch.object(replay.receiver.Receiver, "do_POST", hang_up):
            outcome = call_main(
                replay, replay_case("unanswered", success_event(), **CORRELATED_EXPECTATION))
        self.assertEqual(outcome, (1, [replay_line(
            "unanswered", as_expected=False,
            reason="recorder_rejected: Remote end closed connection without response",
        )]))

    def test_flux_replay_sends_each_request_with_a_five_second_timeout(self):
        replay = load_replay()
        with patch.object(replay.OPENER, "open", wraps=replay.OPENER.open) as send:
            returncode, _ = call_main(
                replay, replay_case("success", success_event(), **CORRELATED_EXPECTATION))
        self.assertEqual(returncode, 0)
        send.assert_called_once()
        self.assertEqual(send.call_args.args[0].timeout, 5)

    def test_flux_replay_reports_failed_observer_run(self):
        replay = load_replay()
        with tempfile.TemporaryDirectory() as work:
            broken = Path(work) / "observer.py"
            broken.write_text("raise SystemExit(3)\n")
            with patch.object(replay, "OBSERVER", broken):
                outcome = call_main(
                    replay, replay_case("broken", success_event(), **CORRELATED_EXPECTATION))
        self.assertEqual(outcome, (1, [replay_line(
            "broken", reason="observer_failed: exit status 3", as_expected=False,
        )]))


AUDITED_RUN = """
import json, os, runpy, sys

log, script = sys.argv[1:]
connects, processes, others = [], [], []


def hook(event, args):
    if event == "socket.connect":
        connects.append(args[1])
    elif event in ("subprocess.Popen", "os.posix_spawn", "os.exec"):
        processes.append([os.fsdecode(args[0]), [os.fsdecode(arg) for arg in args[1]]])
    elif event in ("os.system", "os.spawn", "os.fork", "os.forkpty"):
        others.append(event)


sys.addaudithook(hook)
sys.argv = [script]
try:
    runpy.run_path(script, run_name="__main__")
finally:
    with open(log, "w") as stream:
        json.dump({"connects": connects, "processes": processes, "others": others}, stream)
"""


class FluxReadonlyTests(unittest.TestCase):
    def test_flux_readonly_p6_1_connects_and_processes(self):
        with tempfile.TemporaryDirectory() as work:
            log = Path(work) / "audit.json"
            result = subprocess.run(
                [sys.executable, "-c", AUDITED_RUN, str(log), str(REPLAY)],
                cwd=work, capture_output=True, text=True, check=False, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            audit = json.loads(log.read_text())
        self.assertGreaterEqual(len(audit["connects"]), 9)
        self.assertEqual({address[0] for address in audit["connects"]}, {"127.0.0.1"})
        self.assertGreaterEqual(len(audit["processes"]), 9)
        observer = [sys.executable, [
            sys.executable, str(ROOT / "observer.py"), "flux", "-", str(ROOT / FLUX_MAP),
        ]]
        for process in audit["processes"]:
            self.assertEqual(process, observer)
        self.assertEqual(audit["others"], [])

    def test_flux_readonly_p6_2_ignores_proxy_setting(self):
        received = []

        class Proxy(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(self.path)
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_error(502)

            def log_message(self, _format, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Proxy)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            env = {key: value for key, value in os.environ.items()
                   if key.lower() not in ("http_proxy", "no_proxy")}
            env["http_proxy"] = f"http://127.0.0.1:{server.server_port}"
            result = run_replay(env=env)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        self.assertEqual(received, [])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


REPO = ROOT.parents[2]
FLUX_DOCS = (
    REPO / "docs/integrations/release-evidence/flux-reconciliation.md",
    ROOT / "README.md",
    ROOT / "flux/live/README.md",
)
DOCUMENTED_REPLAY = re.compile(r"From\s+`([^`]+)`,\s+run:?\s+(?:```sh\n|`)(python [^`\n]+)")


class FluxDocsTests(unittest.TestCase):
    def documented_replay(self, path):
        found = DOCUMENTED_REPLAY.search(path.read_text())
        self.assertIsNotNone(found, path)
        return found.groups()

    def test_flux_docs_p8_1_command_fields_and_limits(self):
        for path in FLUX_DOCS:
            with self.subTest(path=str(path.relative_to(REPO))):
                directory, command = self.documented_replay(path)
                self.assertEqual((directory, command.strip()),
                                 ("examples/integrations/expansion", "python flux/replay.py"))
                text = " ".join(path.read_text().split())
                for stated in (
                    "`severity: info`",
                    "`reason: ReconciliationSucceeded`",
                    "`action: Reconcile`",
                    "`reportingController: kustomize-controller`",
                    ("A `Reconcile` event sent while a Kustomization is being deleted "
                     "can still match"),
                ):
                    self.assertIn(stated, text)
                self.assertRegex(text, r"A match is not (independent )?proof of a deployment")

    def test_flux_docs_p8_2_copied_command_runs(self):
        for path in FLUX_DOCS:
            with self.subTest(path=str(path.relative_to(REPO))):
                directory, command = self.documented_replay(path)
                program, *arguments = command.split()
                self.assertEqual(program, "python")
                result = subprocess.run(
                    [sys.executable, *arguments], cwd=REPO / directory,
                    capture_output=True, text=True, check=False, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
