#!/usr/bin/env python3
"""Fail-closed security guard for the privileged CLA workflows.

Run: python3 scripts/check_cla_workflow_security.py
Exit status 0 means every property below holds; any violation prints a FAIL line and exits 1.

The guard checks properties, not a particular action. For the first-party fetch of the protected staging branch, it verifies:
  - the repository identity is a constant that must match GITHUB_REPOSITORY;
  - the branch and the protocol are constants (refs/heads/staging only, https://github.com only);
  - the commit is resolved from the protected branch, fetched by full SHA, and verified (HEAD must equal it);
  - no pull request ref, PR head, event field or input reaches any command;
  - the token is passed only in an environment variable of the two commands that contact GitHub, never in an argument,
    a configuration file, a log or the workspace;
  - git runs isolated: no system or global configuration, no hooks, no templates, no submodules, no prompts;
  - nothing persists credentials (no git config writes, no credential store, no remote added);
  - every failure stops the job (strict shell, no '|| true', no continue-on-error, no early success exit);
  - git metadata is removed after the verified tree is in place.

The tests in tests/test_cla_v2_presentation.py and tests/test_cla_trusted_fetch_security.py call violations() directly.
Set CLA_GUARD_ROOT to check another tree (used by the adversarial tests).
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
FETCH_STEP_MARK = "Fetch the protected staging commit"
PRODUCTION = "cla-v2-production.yml"
TRUSTED = "cla-v2-trusted-shadow.yml"
PROTECTED_REPOSITORY = "AIGovDev/aigov-core"


def strip_comments(text: str) -> str:
    return re.sub(r"(?m)^\s*#.*$", "", text)


def step_block(text: str, mark: str) -> str | None:
    """The text of the step whose name contains mark, up to the next step or job."""
    m = re.search(r"(?m)^      - name: [^\n]*" + re.escape(mark) + r"[^\n]*\n", text)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r"(?m)^      - |^  [A-Za-z0-9_-]+:\s*$", rest)
    return text[m.start(): m.end() + (nxt.start() if nxt else len(rest))]


def run_text(block: str) -> str:
    m = re.search(r"(?ms)^        run: \|\n(.*)", block)
    return m.group(1) if m else ""


def env_text(block: str) -> str:
    m = re.search(r"(?ms)^        env:\n(.*?)(?=^        run:|\Z)", block)
    return m.group(1) if m else ""


def fetch_violations(label: str, text: str) -> list[str]:
    out: list[str] = []
    block = step_block(text, FETCH_STEP_MARK)
    if block is None:
        return [f"{label}: the protected staging fetch step is missing"]
    run = run_text(block)
    env = env_text(block)

    def need(cond: bool, message: str) -> None:
        if not cond:
            out.append(f"{label}: {message}")

    # Only the token is passed, and only through the environment.
    env_keys = re.findall(r"(?m)^          ([A-Z_]+):", env)
    need(env_keys == ["GH_TOKEN"], f"the fetch step may receive only GH_TOKEN from the environment (found {env_keys})")
    need("${{ github.token }}" in env, "the token must be the ephemeral github.token")
    # No expression interpolation in the script: nothing from the event, the inputs or the PR reaches a command.
    need("${{" not in run, "the fetch script must not interpolate any expression")
    need("github.event" not in block and "inputs." not in block, "no event or input value may reach the fetch step")
    need("refs/pull" not in run and "/merge" not in run and "head.sha" not in run and "head.ref" not in run,
         "no pull request ref or head may be fetched")
    # Trusted identity and the only ref.
    need(re.search(r'expected_repository="' + re.escape(PROTECTED_REPOSITORY) + r'"', run) is not None,
         "the repository identity must be the protected constant")
    need('"${GITHUB_REPOSITORY}" != "${expected_repository}"' in run,
         "the workflow must refuse any repository other than the protected one")
    need("refs/heads/staging" in run and "refs/heads/main" not in run,
         "the fetch must resolve refs/heads/staging only")
    need("https://github.com/" in run and "file://" not in run and "protocol.file.allow=never" in run,
         "the remote must be the constant https URL, with the file protocol refused")
    # Verified commit.
    need(re.search(r"\^\[0-9a-f\]\{40\}\$", run) is not None, "the resolved commit must be checked as a full 40-hex SHA")
    need('fetch --quiet --no-tags --no-recurse-submodules --depth 1 "${remote}" "${staging_sha}"' in run,
         "the commit must be fetched by its full SHA without tags or submodules")
    need('rev-parse HEAD)" != "${staging_sha}"' in run, "HEAD must be verified against the resolved commit")
    need(".gitmodules" in run, "a commit that declares submodules must be refused")
    # Token exposure: argument-free delivery only.
    need("GIT_CONFIG_VALUE_0=" in run and run.count("GIT_CONFIG_VALUE_0=") >= 2,
         "the credential must be delivered through GIT_CONFIG_VALUE_0 for each network command")
    need(not re.search(r"(?i)\b(-H|--header)\b", run), "no header may be passed as a command argument")
    need(run.count("extraheader") == run.count("GIT_CONFIG_KEY_0=http.https://github.com/.extraheader"),
         "the header may be set only through GIT_CONFIG_KEY_0 in the environment of a git command")
    # The header is built in a variable assignment (never printed) and used only through GIT_CONFIG_VALUE_0.
    commands = re.sub(r'(?m)^\s*auth_header="[^\n]*"\s*$', "", run)
    commands = re.sub(r'GIT_CONFIG_VALUE_0="\$\{auth_header\}"', "", commands)
    need(not re.search(r"(?i)authorization:\s*(basic|bearer|token)\s", commands),
         "no literal authorization header may appear in a command line")
    need("add-mask" in run, "the token and its header must be masked in logs")
    need(re.search(r"(?m)\bset\s+-[a-zA-Z]*x", run) is None and "xtrace" not in run,
         "shell tracing must stay off (it prints the token)")
    # Isolation and no persistence.
    for needle, why in [
        ("GIT_CONFIG_NOSYSTEM=1", "system git configuration must be ignored"),
        ("GIT_CONFIG_GLOBAL=/dev/null", "global git configuration must be ignored"),
        ("core.hooksPath=/dev/null", "hooks must be disabled"),
        ("--template=", "git templates (which carry hooks) must be empty"),
        ("credential.helper=", "credential helpers must be disabled"),
        ("GIT_TERMINAL_PROMPT=0", "git must not prompt"),
        ("--no-recurse-submodules", "submodules must not be fetched"),
    ]:
        need(needle in run, why)
    for forbidden, why in [
        (r"git[^\n]*\bconfig\b[^\n]*(--global|--local|--system)", "git configuration must not be written"),
        (r"\bremote\s+add\b", "no remote may be added to the clone"),
        (r"credential-store|\.git-credentials|credential\s+approve", "no credential may be stored"),
        (r"\|\|\s*true|continue-on-error|\|\|\s*exit\s*0", "a failure must never be tolerated"),
    ]:
        need(re.search(forbidden, run) is None and "continue-on-error" not in block, why)
    need("rm -rf .git" in run, "git metadata must be removed after verification")
    # Working tree used by the engine: the fetch directory only.
    need("working-directory: ${{ runner.temp }}/trusted-staging" in text,
         "the engine must run only from the verified fetch directory")
    return out


def pinned_checkout_violations(label: str, text: str, mark: str = "Checkout protected staging code only") -> list[str]:
    """Restored form (approved): the protected staging branch is checked out with actions/checkout pinned by full commit SHA,
    ref fixed to staging, credentials not persisted, and nothing from the event or an input reaches the step."""
    block = step_block(text, mark)
    if block is None:
        return [f"{label}: the protected staging checkout step is missing"]
    code = strip_comments(block)
    out: list[str] = []
    if not re.search(r"(?m)^\s*uses:\s*actions/checkout@[0-9a-f]{40}\b", code):
        out.append(f"{label}: the protected checkout must use actions/checkout pinned by a full commit SHA")
    if not re.search(r"(?m)^\s*ref:\s*staging\s*$", code):
        out.append(f"{label}: the protected checkout must fix ref to staging")
    if not re.search(r"(?m)^\s*persist-credentials:\s*false\s*$", code):
        out.append(f"{label}: the protected checkout must set persist-credentials: false")
    if "github.event" in code or "inputs." in code or "pull_request" in code:
        out.append(f"{label}: no event, input or pull request value may reach the protected checkout")
    return out


def protected_staging_violations(label: str, text: str) -> list[str]:
    """Either the custom first-party fetch (earlier form) or the restored SHA-pinned checkout must be present, and must pass."""
    if step_block(text, "Fetch the protected staging") is not None:
        return fetch_violations(label, text)
    for mark in ("Checkout protected staging code only", "Checkout trusted staging code"):
        if step_block(text, mark) is not None:
            return pinned_checkout_violations(label, text, mark)
    return [f"{label}: the protected staging checkout step is missing"]


def engine_violations(label: str, text: str) -> list[str]:
    out: list[str] = []
    stripped = strip_comments(text)
    if "actions/checkout" in stripped:
        # A checkout action is allowed only with its credentials disabled.
        if "persist-credentials: false" not in stripped:
            out.append(f"{label}: an actions/checkout step must set persist-credentials: false")
    if re.search(r"(?m)^\s*(run|with|env).*github\.event\.pull_request\.head", stripped):
        out.append(f"{label}: the PR head must never be interpolated")
    if "PERSONAL_ACCESS_TOKEN" in stripped:
        out.append(f"{label}: a long-lived PAT must never be used")
    return out


def violations(root: Path) -> list[str]:
    out: list[str] = []
    wf = root / ".github" / "workflows"

    # The retired CLA Assistant workflow must not exist.
    if (wf / "cla.yml").exists():
        out.append("cla.yml: retired CLA Assistant workflow must not exist")

    # ── CLA v2 enforcement (privileged, writes the required status) ──────────────
    prod_path = wf / PRODUCTION
    if not prod_path.exists():
        out.append(f"{PRODUCTION}: missing")
        return out
    prod = prod_path.read_text(encoding="utf-8")
    prod_s = strip_comments(prod)
    if not re.search(r"(?m)^permissions:\s*\{\}\s*$", prod):
        out.append(f"{PRODUCTION}: workflow must deny permissions by default")
    if "pull_request_target:" not in prod or "issue_comment:" not in prod:
        out.append(f"{PRODUCTION}: preserve the CLA PR and signing triggers")
    if not re.search(r"(?m)^\s*cancel-in-progress:\s*false\s*$", prod):
        out.append(f"{PRODUCTION}: do not cancel in-flight signature writes")
    if "PERSONAL_ACCESS_TOKEN" in prod_s:
        out.append(f"{PRODUCTION}: never add a long-lived PAT")
    if "github.event.pull_request.head" in prod_s:
        out.append(f"{PRODUCTION}: never interpolate the untrusted PR head")
    if not re.search(r"(?m)^\s*group:\s*cla-v2-signatures-global\s*$", prod):
        out.append(f"{PRODUCTION}: serialize writes with the cla-v2-signatures-global concurrency group")
    if "${{ github.token }}" not in prod and "secrets.GITHUB_TOKEN" not in prod:
        out.append(f"{PRODUCTION}: use the ephemeral GitHub token only")
    out += protected_staging_violations(PRODUCTION, prod)
    out += engine_violations(PRODUCTION, prod)

    # ── CLA v2 trusted audit (read-only) ────────────────────────────────────────
    trusted_path = wf / TRUSTED
    if trusted_path.exists():
        tr = trusted_path.read_text(encoding="utf-8")
        tr_s = strip_comments(tr)
        if "statuses: write" in tr_s:
            out.append(f"{TRUSTED}: the trusted audit must not hold statuses: write")
        if "github.event.pull_request.head" in tr_s:
            out.append(f"{TRUSTED}: never interpolate the untrusted PR head")
        if not re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*\n", tr):
            out.append(f"{TRUSTED}: default permissions must be contents: read")
        out += protected_staging_violations(TRUSTED, tr)
        out += engine_violations(TRUSTED, tr)

    return out


def main() -> int:
    root = Path(os.environ.get("CLA_GUARD_ROOT", DEFAULT_ROOT))
    found = violations(root)
    if found:
        for issue in found:
            print("FAIL:", issue)
        return 1
    print("PASS: CLA workflow security invariants (first-party protected fetch, isolation, no credential persistence)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
