#!/usr/bin/env python3
"""Fail-closed static regression checks for privileged CLA workflow configuration.

Run: python3 scripts/check_cla_workflow_security.py
Exit 0 means every check holds; any violation prints FAIL and exits 1.
This is a configuration guard, not a substitute for action-code review.

violations(root) returns the failures for a repository tree, so tests can run the guard against mutated copies.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = "cla-v2-production.yml"
TRUSTED = "cla-v2-trusted-shadow.yml"
# The checkout must be the immutable, SHA-pinned action. A tag or a branch is refused.
CHECKOUT_PIN = re.compile(r"uses:\s*actions/checkout@[0-9a-f]{40}\b")


def strip_comments(text: str) -> str:
    return re.sub(r"(?m)^\s*#.*$", "", text)


def checkout_violations(label: str, text: str) -> list[str]:
    """Properties of every checkout step: what is checked out, with which credentials, and what it can reach."""
    out: list[str] = []
    body = strip_comments(text)
    for step in re.split(r"(?m)^      - ", body):
        if "actions/checkout" not in step:
            continue
        if not CHECKOUT_PIN.search(step):
            out.append(f"{label}: actions/checkout must be pinned to a full commit SHA (not a tag or branch)")
        if re.search(r"(?m)^\s*ref:\s*(staging|main)\s*$", step) is None:
            out.append(f"{label}: checkout ref must be the literal protected branch (staging or main)")
        if "persist-credentials: false" not in step:
            out.append(f"{label}: checkout must set persist-credentials: false")
        for key in ("repository:", "token:", "submodules:", "fetch-ref:"):
            if re.search(r"(?m)^\s*" + re.escape(key), step):
                out.append(f"{label}: checkout must not set {key} (it would change the repository, the credential or the content)")
        if re.search(r"(?m)^\s*ref:\s*\$\{\{", step):
            out.append(f"{label}: checkout ref must not be an expression")
    return out


def violations(root: Path) -> list[str]:
    out: list[str] = []
    wf = root / ".github" / "workflows"

    # The retired CLA Assistant workflow must not exist.
    if (wf / "cla.yml").exists():
        out.append("cla.yml: the retired CLA Assistant workflow must not exist")

    prod_path = wf / PRODUCTION
    if not prod_path.exists():
        return out + [f"{PRODUCTION}: missing"]
    prod = prod_path.read_text(encoding="utf-8")
    prod_s = strip_comments(prod)

    # CLA v2 enforcement: the privileged job that writes the required status.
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
    if "${{ github.token }}" not in prod and "secrets.GITHUB_TOKEN" not in prod:
        out.append(f"{PRODUCTION}: use the ephemeral GitHub token only")
    if not re.search(r"(?m)^\s*group:\s*cla-v2-signatures-global\s*$", prod):
        out.append(f"{PRODUCTION}: serialize writes with the cla-v2-signatures-global concurrency group")
    if not re.search(r"(?m)^\s*ref:\s*(staging|main)\s*$", prod):
        out.append(f"{PRODUCTION}: must check out protected branch code (staging or main)")
    if "persist-credentials: false" not in prod:
        out.append(f"{PRODUCTION}: must not persist credentials after checkout")
    out += checkout_violations(PRODUCTION, prod)

    # CLA v2 trusted audit: read-only, protected code only.
    trusted_path = wf / TRUSTED
    if trusted_path.exists():
        tr = trusted_path.read_text(encoding="utf-8")
        tr_s = strip_comments(tr)
        if "statuses: write" in tr_s:
            out.append(f"{TRUSTED}: the trusted audit must not hold statuses: write")
        if "github.event.pull_request.head" in tr_s:
            out.append(f"{TRUSTED}: never interpolate the untrusted PR head")
        if "PERSONAL_ACCESS_TOKEN" in tr_s:
            out.append(f"{TRUSTED}: never add a long-lived PAT")
        if not re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*\n", tr):
            out.append(f"{TRUSTED}: default permissions must be contents: read")
        out += checkout_violations(TRUSTED, tr)
    return out


def main() -> int:
    issues = violations(DEFAULT_ROOT)
    if issues:
        for issue in issues:
            print("FAIL:", issue)
        return 1
    print("PASS: CLA workflow security invariants (pinned checkout, protected ref, no credential persistence, trusted boundaries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
