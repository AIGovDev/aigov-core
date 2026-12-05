"""Negative controls for component-sensitive execution (agent-reference scope) and its integration gate.

1. The integration gate accepts a skipped component only when the scope job succeeded and declared that component 'false'. Every
   other combination (scope failed, scope missing, output true, output missing, a failed or cancelled component) must fail.
2. The change detection runs on a real git repository: documentation-only changes run no component; any Core, SDK, or Rust change
   runs the components it covers; a failed diff, a missing base, or a non-pull-request event runs every component (fail-closed).
"""

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows" / "agent-reference.yml"
COMPONENTS = ["build-release-core", "in-process", "core-service", "customer-pilot", "crash-consistency", "sdk-wheel"]
EXPECT = "in-process,core-service,customer-pilot,crash-consistency,sdk-wheel"


def _job(name):
    return yaml.safe_load(WF.read_text(encoding="utf-8"))["jobs"][name]


def _gate_run():
    return _job("integration-gate")["steps"][0]["run"]


def _gate(needs):
    env = {**os.environ, "NEEDS": json.dumps(needs), "EXPECT": EXPECT}
    return subprocess.run(["bash", "-c", _gate_run()], env=env, capture_output=True, text=True).returncode


def _scope(result="success", outputs=None):
    outs = {c: "true" for c in COMPONENTS} if outputs is None else outputs
    return {"result": result, "outputs": outs}


def _needs(scope, **jobs):
    base = {"scope": scope}
    base.update({k: {"result": v} for k, v in jobs.items()})
    return base


ALL_OK = {k: "success" for k in ["in-process", "core-service", "customer-pilot", "crash-consistency", "sdk-wheel"]}


@unittest.skipUnless(shutil.which("jq"), "jq is required (preinstalled on the CI runner)")
class IntegrationGateScopeControls(unittest.TestCase):
    def test_all_components_succeeded_passes(self):
        self.assertEqual(_gate(_needs(_scope(), **ALL_OK)), 0)

    def test_skip_is_a_pass_only_when_scope_succeeded_and_declared_false(self):
        outs = {c: "false" for c in COMPONENTS}
        skipped = {k: "skipped" for k in ALL_OK}
        self.assertEqual(_gate(_needs(_scope(outputs=outs), **skipped)), 0)

    def test_skip_with_scope_output_true_fails(self):
        skipped = {k: "skipped" for k in ALL_OK}
        self.assertNotEqual(_gate(_needs(_scope(), **skipped)), 0)

    def test_skip_when_scope_failed_fails_even_if_declared_false(self):
        outs = {c: "false" for c in COMPONENTS}
        skipped = {k: "skipped" for k in ALL_OK}
        self.assertNotEqual(_gate(_needs(_scope(result="failure", outputs=outs), **skipped)), 0)

    def test_skip_when_scope_missing_fails(self):
        skipped = {k: "skipped" for k in ALL_OK}
        needs = {k: {"result": v} for k, v in skipped.items()}
        self.assertNotEqual(_gate(needs), 0)

    def test_skip_when_output_missing_fails(self):
        outs = {c: "false" for c in COMPONENTS if c != "sdk-wheel"}
        needs = _needs(_scope(outputs=outs), **{k: "skipped" for k in ALL_OK})
        self.assertNotEqual(_gate(needs), 0)

    def test_failed_or_cancelled_component_fails_even_if_declared_false(self):
        outs = {c: "false" for c in COMPONENTS}
        for state in ("failure", "cancelled", "timed_out", "missing"):
            with self.subTest(state=state):
                jobs = dict(ALL_OK)
                jobs["core-service"] = state
                needs = _needs(_scope(outputs=outs), **jobs)
                if state == "missing":
                    del needs["core-service"]
                self.assertNotEqual(_gate(needs), 0)

    def test_empty_expectation_never_passes(self):
        env = {**os.environ, "NEEDS": json.dumps(_needs(_scope(), **ALL_OK)), "EXPECT": ""}
        self.assertNotEqual(subprocess.run(["bash", "-c", _gate_run()], env=env, capture_output=True, text=True).returncode, 0)


def _detect_run():
    job = _job("scope")
    return next(s["run"] for s in job["steps"] if s.get("id") == "detect")


def _git(cwd, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


def _detect(repo, base, head, event="pull_request"):
    out = repo / "gh_output.txt"
    out.write_text("", encoding="utf-8")
    env = {**os.environ, "EVENT_NAME": event, "BASE_SHA": base, "HEAD_SHA": head, "GITHUB_OUTPUT": str(out)}
    rc = subprocess.run(["bash", "-c", _detect_run()], cwd=repo, env=env, capture_output=True, text=True).returncode
    values = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if "=" in line)
    return rc, values


@unittest.skipUnless(shutil.which("git") and shutil.which("jq"), "git and jq are required")
class ChangeDetectionControls(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        for path in ("rust/src/lib.rs", "python/aigov_py/x.py", "scripts/a.sh", "docs/readme.md", "Cargo.toml"):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text("v1\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "base")
        self.base = _git(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _change(self, path):
        (self.repo / path).write_text("v2\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", f"change {path}")
        return _git(self.repo, "rev-parse", "HEAD")

    def test_documentation_only_change_runs_no_component(self):
        head = self._change("docs/readme.md")
        rc, vals = _detect(self.repo, self.base, head)
        self.assertEqual(rc, 0)
        self.assertTrue(all(vals[c] == "false" for c in COMPONENTS), vals)

    def test_python_change_runs_the_core_and_sdk_components_and_the_build(self):
        head = self._change("python/aigov_py/x.py")
        rc, vals = _detect(self.repo, self.base, head)
        self.assertEqual(rc, 0)
        for c in ("in-process", "core-service", "customer-pilot", "crash-consistency", "sdk-wheel", "build-release-core"):
            self.assertEqual(vals[c], "true", c)

    def test_rust_change_runs_the_build_and_core_components_but_not_the_sdk(self):
        head = self._change("rust/src/lib.rs")
        rc, vals = _detect(self.repo, self.base, head)
        self.assertEqual(rc, 0)
        self.assertEqual(vals["build-release-core"], "true")
        self.assertEqual(vals["core-service"], "true")
        self.assertEqual(vals["sdk-wheel"], "false")

    def test_script_change_is_treated_as_core_and_sdk(self):
        head = self._change("scripts/a.sh")
        rc, vals = _detect(self.repo, self.base, head)
        self.assertEqual(rc, 0)
        self.assertEqual(vals["sdk-wheel"], "true")
        self.assertEqual(vals["in-process"], "true")

    def test_failed_diff_runs_every_component(self):
        head = self._change("docs/readme.md")
        rc, vals = _detect(self.repo, "0" * 40, head)
        self.assertEqual(rc, 0)
        self.assertTrue(all(vals[c] == "true" for c in COMPONENTS), vals)

    def test_missing_base_or_non_pull_request_event_runs_every_component(self):
        head = self._change("docs/readme.md")
        for base, event in (("", "pull_request"), (self.base, "push"), (self.base, "workflow_dispatch")):
            with self.subTest(base=base, event=event):
                rc, vals = _detect(self.repo, base, head, event=event)
                self.assertEqual(rc, 0)
                self.assertTrue(all(vals[c] == "true" for c in COMPONENTS), vals)


class ScopeJobConfiguration(unittest.TestCase):
    def test_every_component_job_depends_on_the_scope(self):
        for name in ("build-release-core", "in-process", "core-service", "customer-pilot", "crash-consistency", "sdk-wheel"):
            with self.subTest(job=name):
                self.assertIn("scope", _job(name)["needs"])
                self.assertIn("scope.outputs", str(_job(name)["if"]))

    def test_integration_gate_depends_on_the_scope_and_always_runs(self):
        job = _job("integration-gate")
        self.assertIn("scope", job["needs"])
        self.assertIn("always()", str(job["if"]))


if __name__ == "__main__":
    unittest.main()
