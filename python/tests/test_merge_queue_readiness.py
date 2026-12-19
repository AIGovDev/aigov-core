"""Merge-queue readiness for staging: every required check reports on merge-group commits, and the CLA publishes
on the group commit for the pull request it names. Invariants are fail-closed: an unknown queue branch, a base other
than staging, or an unsigned contributor must not produce a passing status."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import cla_audit
import cla_enforcement

REQUIRED_CHECK_WORKFLOWS = {
    "aigov-ci.yml": "aigov-core-portable",
    "python-aigov.yml": "python-smoke",
    "oss-developer-experience.yml": "oss-developer-experience-checks",
    "enforce-branch-policy.yml": "enforce-branch-policy",
    "compliance.yml": "compliance-gate",
    "agent-reference.yml": "integration-gate",
    "security.yml": "security-gate",
    "cla-enforcement.yml": None,  # publishes "CLA / agreement" from its script
}
GROUP_SHA = "c" * 40
PR_SHA = "d" * 40


def _triggers(name: str) -> dict:
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    return data.get(True, data.get("on")) or {}


@pytest.mark.parametrize("workflow", sorted(REQUIRED_CHECK_WORKFLOWS))
def test_required_check_workflow_listens_for_merge_group(workflow: str) -> None:
    triggers = _triggers(workflow)
    assert "merge_group" in triggers, (
        f"{workflow} must run on merge_group so its required check reports on the queue"
    )
    assert triggers["merge_group"] == {"types": ["checks_requested"]}


def test_branch_policy_fails_closed_for_queue_groups_outside_staging() -> None:
    text = (WORKFLOWS / "enforce-branch-policy.yml").read_text(encoding="utf-8")
    assert "merge_group" in text
    assert "only 'staging' is configured for the queue" in text
    assert "exit 1" in text


def test_compliance_merge_group_uses_the_group_shas() -> None:
    text = (WORKFLOWS / "compliance.yml").read_text(encoding="utf-8")
    assert "MG_BASE_SHA" in text and "MG_HEAD_SHA" in text
    assert "does not match the merge group head" in text


def test_security_and_agent_reference_use_group_ranges() -> None:
    security = (WORKFLOWS / "security.yml").read_text(encoding="utf-8")
    assert "github.event.merge_group.base_sha" in security
    agent = (WORKFLOWS / "agent-reference.yml").read_text(encoding="utf-8")
    assert "github.event.merge_group.head_sha" in agent


@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/gh-readonly-queue/staging/pr-635-" + GROUP_SHA,
        "gh-readonly-queue/staging/pr-7-" + GROUP_SHA,
    ],
)
def test_queue_branch_names_one_staging_pull_request(ref: str) -> None:
    assert cla_enforcement.queue_pull_request(ref) == int(
        ref.split("pr-")[1].split("-")[0]
    )


@pytest.mark.parametrize(
    "ref",
    [
        "",
        None,
        "refs/heads/gh-readonly-queue/main/pr-635-"
        + GROUP_SHA,  # not the staging queue
        "refs/heads/gh-readonly-queue/staging/pr-0-"
        + GROUP_SHA,  # PR numbers start at 1
        "refs/heads/gh-readonly-queue/staging/pr-635-"
        + "C" * 40,  # uppercase SHA is not a commit name
        "refs/heads/gh-readonly-queue/staging/pr-635-" + GROUP_SHA + "-extra",
        "refs/heads/feature/pr-635-" + GROUP_SHA,
    ],
)
def test_queue_branch_names_refused_when_not_a_single_staging_pr(ref) -> None:
    with pytest.raises(cla_audit.AuditError):
        cla_enforcement.queue_pull_request(ref)


def _run_cla_on_group(monkeypatch, tmp_path: Path, audit_result):
    event = {
        "merge_group": {
            "head_ref": "refs/heads/gh-readonly-queue/staging/pr-635-" + GROUP_SHA,
            "head_sha": GROUP_SHA,
            "base_ref": "refs/heads/staging",
            "base_sha": "b" * 40,
        }
    }
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    published: list[tuple] = []
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "merge_group")
    monkeypatch.setenv("GITHUB_REPOSITORY", "AIGovDev/aigov-core")
    monkeypatch.setattr(
        cla_enforcement,
        "request",
        lambda method, path, *a, **k: {"head": {"sha": PR_SHA}, "number": 635},
    )
    monkeypatch.setattr(cla_enforcement, "audit", lambda repo, number: audit_result)
    monkeypatch.setattr(
        cla_enforcement,
        "publish",
        lambda repo, sha, state, desc: published.append((sha, state, desc)),
    )
    rc = cla_enforcement.main()
    return rc, published


def test_cla_merge_group_publishes_on_the_group_commit(
    monkeypatch, tmp_path: Path
) -> None:
    rc, published = _run_cla_on_group(monkeypatch, tmp_path, audit_result=(None, []))
    assert rc == 0
    assert published == [
        (GROUP_SHA, "success", "All contributors have verified CLA evidence")
    ]


def test_cla_merge_group_with_unsigned_contributor_fails_on_the_group_commit(
    monkeypatch, tmp_path: Path
) -> None:
    rc, published = _run_cla_on_group(
        monkeypatch, tmp_path, audit_result=(None, ["someone"])
    )
    assert rc == 1
    assert published and published[0][0] == GROUP_SHA and published[0][1] == "failure"


def test_cla_merge_group_refuses_a_malformed_group_head(
    monkeypatch, tmp_path: Path
) -> None:
    event = {
        "merge_group": {
            "head_ref": "refs/heads/gh-readonly-queue/staging/pr-635-" + GROUP_SHA,
            "head_sha": "short",
        }
    }
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "merge_group")
    monkeypatch.setenv("GITHUB_REPOSITORY", "AIGovDev/aigov-core")
    with pytest.raises(cla_audit.AuditError):
        cla_enforcement.main()
