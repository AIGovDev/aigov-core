#!/usr/bin/env python3
"""Negative controls for the compliance 'Compute change flags' step.

The test runs the exact shell block from .github/workflows/compliance.yml against real git repositories, so the
workflow's own logic is what is exercised. It proves three things the gate must do:

1. A change to core code without an audit report sets needs_report=true and the report gate fails it.
2. A documentation-only change does not require a report.
3. A broken diff (unknown base commit) fails the step. It must never pass as "no core changes".

Usage: python3 scripts/ci/test_compliance_change_flags.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "compliance.yml"


def step_definition() -> tuple[str, dict[str, str]]:
    """The run script and env block of the 'Compute change flags' step, exactly as the workflow defines them."""
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for step in doc["jobs"]["changes"]["steps"]:
        if step.get("name") == "Compute change flags" or step.get("id") == "diff":
            return step["run"], {k: str(v) for k, v in (step.get("env") or {}).items()}
    raise SystemExit("compliance.yml: 'Compute change flags' step not found")


# Values a local run gives the expressions the workflow reads from the event. The base is a real branch; the head is a feature branch.
LOCAL_VALUES = {
    "${{ github.head_ref }}": "feature",
    "${{ github.event.before }}": "",
    "${{ github.actor }}": "local-test",
    "${{ github.event.pull_request.user.login }}": "local-author",
    "${{ github.event.pull_request.head.ref }}": "feature",
}


def local_env(env: dict[str, str], base_ref: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in env.items():
        for expr, local in LOCAL_VALUES.items():
            value = value.replace(expr, local)
        out[key] = value.replace("${{ github.base_ref }}", base_ref)
    return out


def env_default(name: str, default: str) -> str:
    return os.environ.get(name, default)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def make_repo(tmp: Path) -> tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "staging")
    git(repo, "config", "user.email", "ci@example.invalid")
    git(repo, "config", "user.name", "ci")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    # The workflow fetches origin/<base_ref>. A local branch named staging is enough for merge-base.
    git(repo, "checkout", "-q", "-b", "feature")
    return repo, base


def commit(repo: Path, path: str, text: str) -> str:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", f"change {path}")
    return git(repo, "rev-parse", "HEAD")


def run_step(repo: Path, script: str, env_block: dict[str, str], *, head_sha: str,
             base_ref: str = "staging", event: str = "pull_request", base_sha: str = "") -> tuple[int, dict[str, str]]:
    # The workflow passes event values through env; the script reads only those variables. Any expression left in the
    # script is not meaningful locally and is removed.
    script = script.replace("${{ github.base_ref }}", base_ref)
    for expr, local in LOCAL_VALUES.items():
        script = script.replace(expr, local)
    script = re.sub(r"\$\{\{[^}]*\}\}", "", script)
    out = repo / "github_output.txt"
    out.write_text("", encoding="utf-8")
    summary = repo / "github_step_summary.md"
    summary.write_text("", encoding="utf-8")
    env = dict(os.environ)
    env.update(local_env(env_block, base_ref))
    env.update(
        GITHUB_EVENT_NAME=event,
        MG_BASE_SHA=base_sha,
        MG_HEAD_SHA=head_sha,
        GITHUB_OUTPUT=str(out),
        GITHUB_STEP_SUMMARY=str(summary),
        GITHUB_SHA=head_sha,
        GITHUB_ACTOR=env_default("GITHUB_ACTOR", "local-test"),
        GITHUB_REF_NAME=env_default("GITHUB_REF_NAME", "feature"),
    )
    # The workflow runs 'git fetch origin <base>'. Point origin at the repository itself so the fetch is a no-op.
    proc = subprocess.run(
        ["bash", "-c", script], cwd=repo, env=env, capture_output=True, text=True
    )
    flags: dict[str, str] = {}
    for line in out.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            flags[key] = value
    return proc.returncode, flags


def main() -> int:
    script, env_block = step_definition()
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # Scenario 1: core change, no report. Must require a report.
        repo, _ = make_repo(tmp / "s1")
        git(repo, "remote", "add", "origin", str(repo))
        git(repo, "fetch", "-q", "origin")
        head = commit(repo, "rust/src/policy.rs", "pub fn x() {}\n")
        rc, flags = run_step(repo, script, env_block, head_sha=head)
        if rc != 0 or flags.get("needs_report") != "true":
            failures.append(f"core change without report: rc={rc} flags={flags}")

        # Scenario 2: documentation-only change. Must not require a report.
        repo, _ = make_repo(tmp / "s2")
        git(repo, "remote", "add", "origin", str(repo))
        git(repo, "fetch", "-q", "origin")
        head = commit(repo, "docs/notes.md", "note\n")
        rc, flags = run_step(repo, script, env_block, head_sha=head)
        if rc != 0 or flags.get("needs_report") != "false":
            failures.append(f"docs-only change: rc={rc} flags={flags}")

        # Scenario 3: the base branch does not exist. The step must fail, not report "no core changes".
        repo, _ = make_repo(tmp / "s3")
        git(repo, "remote", "add", "origin", str(repo))
        git(repo, "fetch", "-q", "origin")
        head = commit(repo, "rust/src/policy.rs", "pub fn y() {}\n")
        rc, flags = run_step(repo, script, env_block, head_sha=head, base_ref="no-such-base")
        if rc == 0:
            failures.append(f"broken base passed silently: flags={flags}")

        # Merge groups lack PR identity. Manifest-only diffs should match the
        # Dependabot PR exception, while mixed code must still require a report.
        for index, paths, expected in [
            (5, ["rust/Cargo.lock"], "false"),
            (6, ["python/pyproject.toml"], "false"),
            (7, ["rust/Cargo.lock", "rust/src/policy.rs"], "true"),
            (8, [".github/workflows/compliance.yml"], "true"),
        ]:
            repo, base = make_repo(tmp / f"s{index}")
            git(repo, "remote", "add", "origin", str(repo))
            for path in paths:
                head = commit(repo, path, "changed\\n")
            rc, flags = run_step(repo, script, env_block, head_sha=head,
                                 event="merge_group", base_sha=base)
            if rc != 0 or flags.get("needs_report") != expected:
                failures.append(f"merge group {paths}: rc={rc} flags={flags}")

        # Scenario 4: the diff itself fails after fetch and merge-base succeeded. Reproduced with a git wrapper that fails
        # only 'git diff'. The step must fail; it must not report "no core changes".
        repo, _ = make_repo(tmp / "s4")
        git(repo, "remote", "add", "origin", str(repo))
        git(repo, "fetch", "-q", "origin")
        head = commit(repo, "rust/src/policy.rs", "pub fn z() {}\n")
        bindir = tmp / "s4-bin"
        bindir.mkdir()
        real_git = shutil.which("git") or "/usr/bin/git"
        wrapper = bindir / "git"
        wrapper.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "diff" ]; then echo "simulated diff failure" >&2; exit 128; fi\n'
            f'exec "{real_git}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        saved_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{bindir}{os.pathsep}{saved_path}"
        try:
            rc, flags = run_step(repo, script, env_block, head_sha=head)
        finally:
            os.environ["PATH"] = saved_path
        if rc == 0:
            failures.append(f"failed diff passed as 'no core changes': flags={flags}")

    if failures:
        for f in failures:
            print("FAIL:", f, file=sys.stderr)
        return 1
    print("compliance change-flag negative controls: 8 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
