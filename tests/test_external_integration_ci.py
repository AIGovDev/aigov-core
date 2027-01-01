"""Static regression guard for optional integration CI and required Core checks."""
from pathlib import Path
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
OPTIONAL = "external-integration-demos.yml"
RETIRED = {
    "aionara-offline.yml", "langfuse-v4-one-shot.yml", "huggingface-live.yml",
    "expansion-argocd-live.yml", "expansion-flux-live.yml",
    "expansion-backstage-dry-run.yml", "expansion-terraform-mock.yml",
    "grafana-integration.yml", "github-attested-promotion-demo.yml",
}
CHOICES = {
    "huggingface": "cpu-demo", "argocd": "argocd-live", "flux": "flux-live",
    "backstage": "backstage-dry-run", "terraform": "terraform-mock",
    "grafana": "compose-smoke",
}
REQUIRED_JOBS = {
    "aigov-ci.yml": "aigov-core-portable",
    "python-aigov.yml": "python-smoke",
    "oss-developer-experience.yml": "oss-developer-experience-checks",
    "enforce-branch-policy.yml": "enforce-branch-policy",
    "compliance.yml": "compliance-gate",
    "agent-reference.yml": "integration-gate",
    "security.yml": "security-gate",
}


def load(name):
    # BaseLoader preserves GitHub's literal "on" key (not YAML 1.1 true).
    return yaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class ExternalIntegrationCI(unittest.TestCase):
    def test_retired_names_absent(self):
        for name in RETIRED:
            with self.subTest(name=name):
                self.assertFalse((WORKFLOWS / name).exists())

    def test_external_workflow_manual_only(self):
        data = load(OPTIONAL)
        self.assertEqual(set(data["on"]), {"workflow_dispatch"})
        self.assertEqual(data["permissions"], {"contents": "read"})
        selector = data["on"]["workflow_dispatch"]["inputs"]["integration"]
        self.assertEqual(selector["type"], "choice")
        self.assertEqual(selector["required"], "true")
        self.assertEqual(set(selector["options"]), set(CHOICES))

    def test_exactly_one_job_per_selection(self):
        jobs = load(OPTIONAL)["jobs"]
        self.assertEqual(set(jobs), set(CHOICES.values()))
        for choice, job_id in CHOICES.items():
            with self.subTest(choice=choice):
                job = jobs[job_id]
                self.assertEqual(job["if"], f"inputs.integration == '{choice}'")
                self.assertGreater(int(job["timeout-minutes"]), 0)
                self.assertNotIn("permissions", job)
                self.assertNotIn("continue-on-error", job)
                self.assertEqual(job["steps"][0]["with"]["persist-credentials"], "false")
                self.assertRegex(job["steps"][0]["uses"], r"^actions/checkout@[a-f0-9]{40}$")

    def test_no_other_workflow_invokes_removed_or_optional_workflow(self):
        for path in WORKFLOWS.glob("*.yml"):
            data = load(path.name)
            for job in data.get("jobs", {}).values():
                called = job.get("uses", "")
                for forbidden in RETIRED | {OPTIONAL}:
                    self.assertNotIn("/.github/workflows/" + forbidden, called)

    def test_required_jobs_still_address_pr_and_merge_queue(self):
        for name, job_id in REQUIRED_JOBS.items():
            with self.subTest(name=name):
                data = load(name)
                self.assertIn(job_id, data["jobs"])
                self.assertIn("merge_group", data["on"])
                event = data["on"]["pull_request"]
                self.assertIn("staging", event["branches"])
                self.assertIn("main", event["branches"])
                self.assertNotIn("paths", event)
                self.assertNotIn("paths-ignore", event)

    def test_cla_and_release_workflows_remain_separate(self):
        cla = load("cla-enforcement.yml")
        self.assertIn("merge_group", cla["on"])
        self.assertIn("pull_request_target", cla["on"])
        self.assertEqual(set(load("sync-huggingface-space.yml")["on"]), {"workflow_dispatch"})
        self.assertEqual(set(load("reusable-attested-image-dry-run.yml")["on"]), {"workflow_call"})
        self.assertIn("tags", load("release-validation.yml")["on"]["push"])


if __name__ == "__main__":
    unittest.main()
