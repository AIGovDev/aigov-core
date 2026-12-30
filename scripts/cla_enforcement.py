#!/usr/bin/env python3
"""First-party CLA: trusted consent writer and fail-closed commit status."""
import base64
import hashlib
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

import cla_audit as trusted_audit
import cla_corporate
from cla_evidence import CONSENT, EvidenceError, record

CONTEXT = "CLA / agreement"
STORE = "signatures/version2/users"
AGREEMENT = "legal/published/individual-contributor-license-agreement.md"

def request(method, path, payload=None, missing_ok=False, token=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(trusted_audit.API + path, data=data, method=method, headers={
        "Authorization": "Bearer " + (token or os.environ["GH_TOKEN"]),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
        "User-Agent": "aigov-cla",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and missing_ok:
            return None
        raise trusted_audit.AuditError(f"GitHub API {method} {path} returned {exc.code}") from exc
    except (urllib.error.URLError, ValueError) as exc:
        raise trusted_audit.AuditError(f"GitHub API {method} {path} failed: {exc}") from exc

def evidence_path(uid):
    if type(uid) is not int or uid <= 0:
        raise trusted_audit.AuditError("Invalid numeric user ID")
    return f"{STORE}/{uid}.json"

def load_evidence(repo, uid):
    path = evidence_path(uid)
    encoded = urllib.parse.quote(path, safe="/")
    item = request("GET", f"/repos/{repo}/contents/{encoded}?ref=cla-signatures", missing_ok=True)
    if item is None:
        return None
    if item.get("encoding") != "base64":
        raise trusted_audit.AuditError("Invalid v2 evidence encoding")
    try:
        value = json.loads(base64.b64decode(item["content"], validate=False))
    except (ValueError, KeyError, TypeError) as exc:
        raise trusted_audit.AuditError("Invalid v2 evidence JSON") from exc
    if not isinstance(value, dict) or value.get("schema") != "aigov-cla-evidence-v1" or value.get("github_user_id") != uid or value.get("repo") != repo:
        raise trusted_audit.AuditError("Invalid v2 evidence identity")
    digest = value.get("evidence_sha256")
    unsigned = {k: v for k, v in value.items() if k != "evidence_sha256"}
    actual = hashlib.sha256(json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if digest != actual:
        raise trusted_audit.AuditError("Tampered v2 evidence")
    return value

def verify_evidence(repo, uid):
    value = load_evidence(repo, uid)
    if value is None:
        return False
    comment = request("GET", f"/repos/{repo}/issues/comments/{value['comment_id']}")
    pr = request("GET", f"/repos/{repo}/pulls/{value['pull_request']}")
    if pr.get("number") != value["pull_request"]:
        raise trusted_audit.AuditError("Signature PR mismatch")
    event = {"issue": {"number": value["pull_request"], "pull_request": {}},
             "comment": comment}
    event["issue"]["pull_request"] = {"url": "verified"}
    try:
        current = record(event, repo, value["agreement_sha256"])
    except EvidenceError as exc:
        raise trusted_audit.AuditError(f"Invalid stored consent: {exc}") from exc
    if current != value:
        raise trusted_audit.AuditError("Stored evidence does not match live GitHub comment")
    return True

def agreement_hash(repo):
    # Read the published agreement from protected main, never from untrusted PR code.
    path = urllib.parse.quote(AGREEMENT, safe="/")
    item = request("GET", f"/repos/{repo}/contents/{path}?ref=main")
    if item.get("encoding") != "base64":
        raise trusted_audit.AuditError("Invalid published agreement encoding")
    return hashlib.sha256(base64.b64decode(item["content"])).hexdigest()

def save_consent(repo, event):
    comment_id = (event.get("comment") or {}).get("id")
    issue_no = (event.get("issue") or {}).get("number")
    if type(comment_id) is not int or type(issue_no) is not int:
        raise trusted_audit.AuditError("Missing comment or PR identifier")
    # Never trust the webhook comment body, author, timestamps or PR designation.
    live_comment = request("GET", f"/repos/{repo}/issues/comments/{comment_id}")
    live_pr = request("GET", f"/repos/{repo}/pulls/{issue_no}")
    if live_pr.get("number") != issue_no:
        raise trusted_audit.AuditError("Not a verified pull request")
    live = {"issue": {"number": issue_no, "pull_request": {"verified": True}},
            "comment": live_comment}
    try:
        evidence = record(live, repo, agreement_hash(repo))
    except EvidenceError as exc:
        raise trusted_audit.AuditError(str(exc)) from exc
    uid = evidence["github_user_id"]
    existing = load_evidence(repo, uid)
    if existing:
        if not verify_evidence(repo, uid):
            raise trusted_audit.AuditError("Existing evidence invalid")
        return
    path = evidence_path(uid)
    encoded = urllib.parse.quote(path, safe="/")
    try:
        request("PUT", f"/repos/{repo}/contents/{encoded}", {
            "message": f"chore(cla): record verified consent for GitHub user {uid}",
            "content": base64.b64encode((json.dumps(evidence, sort_keys=True, indent=2) + "\n").encode()).decode(),
            "branch": "cla-signatures",
        })
    except trusted_audit.AuditError:
        # A concurrent write may have won; only accept a fully verified record.
        if not verify_evidence(repo, uid):
            raise

def audit(repo, number):
    pr = trusted_audit.get(f"/repos/{repo}/pulls/{number}")
    base_sha, head_sha = trusted_audit.pr_shas(pr)
    names = trusted_audit.contributors(repo, number, pr.get("commits"), base_sha, head_sha)
    submitter = pr.get("user")
    if not isinstance(submitter, dict) or type(submitter.get("id")) is not int or not isinstance(submitter.get("login"), str):
        raise trusted_audit.AuditError("Unmapped PR submitter")
    if submitter["login"] in names and names[submitter["login"]] != submitter["id"]:
        raise trusted_audit.AuditError("Conflicting submitter identity")
    names[submitter["login"]] = submitter["id"]
    old = trusted_audit.signatures(repo)
    missing = []
    for login, uid in names.items():
        if (login.casefold(), uid) in trusted_audit.ALLOWLIST or (login in trusted_audit.BOT_IDENTITY_MAP and uid == trusted_audit.BOT_IDENTITY_MAP[login]):
            continue
        if (login.casefold(), uid) in old:
            continue
        if verify_evidence(repo, uid):
            continue
        try:
            if cla_corporate.approved(repo, login, uid, trusted_audit.get):
                continue
        except ValueError as exc:
            raise trusted_audit.AuditError(str(exc)) from exc
        missing.append(login)
    return pr, sorted(missing)

def set_status(repo, sha, state, description):
    if not isinstance(sha, str) or len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha.lower()):
        raise trusted_audit.AuditError("Invalid PR head SHA")
    request("POST", f"/repos/{repo}/statuses/{sha}", {
        "state": state, "context": CONTEXT, "description": description[:140],
    })

def set_check_run(repo, sha, state, description):
    """App-bound result: a check run named like the required context, posted with a GitHub App installation token.

    The App token is supplied only through CLA_CHECK_TOKEN and is never written to output. 'error' is published as
    failure: an unverified result never becomes a pass.
    """
    token = os.environ.get("CLA_CHECK_TOKEN", "")
    if not token:
        raise trusted_audit.AuditError("CLA_PUBLISH requires the App installation token (CLA_CHECK_TOKEN)")
    if not isinstance(sha, str) or len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha.lower()):
        raise trusted_audit.AuditError("Invalid PR head SHA")
    conclusion = "success" if state == "success" else "failure"
    request("POST", f"/repos/{repo}/check-runs", {
        "name": CONTEXT,
        "head_sha": sha,
        "status": "completed",
        "conclusion": conclusion,
        "output": {"title": CONTEXT, "summary": description[:1000]},
    }, token=token)

def publish(repo, sha, state, description):
    """Publish the result. CLA_PUBLISH selects the channel: status (default, unchanged), check (App-bound), or both."""
    mode = os.environ.get("CLA_PUBLISH", "status")
    if mode not in ("status", "check", "both"):
        raise trusted_audit.AuditError("Invalid CLA_PUBLISH mode")
    if mode in ("status", "both"):
        set_status(repo, sha, state, description)
    if mode in ("check", "both"):
        set_check_run(repo, sha, state, description)

MERGE_QUEUE_REF = re.compile(r"^(?:refs/heads/)?gh-readonly-queue/staging/pr-([1-9][0-9]*)-([0-9a-f]{40})$")

def queue_pull_request(head_ref):
    """PR number for a staging merge-queue group. The group branch name encodes the PR that was queued."""
    match = MERGE_QUEUE_REF.fullmatch(head_ref or "")
    if not match:
        raise trusted_audit.AuditError("Merge group does not name a single staging pull request")
    return int(match.group(1))

def check(repo, number, status_sha=None):
    pr = request("GET", f"/repos/{repo}/pulls/{number}")
    # A merge group publishes on the group commit, which the queue requires; a pull request publishes on its head.
    sha = status_sha or (pr.get("head") or {}).get("sha")
    try:
        _, missing = audit(repo, number)
        state = "failure" if missing else "success"
        desc = "Unsigned contributors: " + ", ".join(missing) if missing else "All contributors have verified CLA evidence"
    except (trusted_audit.AuditError, KeyError, TypeError, ValueError) as exc:
        state, desc = "error", f"CLA verification unavailable: {exc}"
    publish(repo, sha, state, desc)
    print(json.dumps({"pr": number, "state": state, "description": desc}))
    return state == "success"

def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    event = json.loads(pathlib.Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    kind = os.environ["GITHUB_EVENT_NAME"]
    if kind == "issue_comment":
        issue = event.get("issue") or {}
        if not issue.get("pull_request"):
            return 0
        number = issue["number"]
        if (event.get("comment") or {}).get("body") == CONSENT:
            try:
                save_consent(repo, event)
            except trusted_audit.AuditError as exc:
                print(f"Consent not recorded: {exc}", file=sys.stderr)
        elif (event.get("comment") or {}).get("body") != "recheck":
            return 0
    elif kind == "pull_request_target":
        number = event["pull_request"]["number"]
    elif kind == "workflow_dispatch":
        number = int(os.environ["PR_NUMBER"])
    elif kind == "merge_group":
        group = event.get("merge_group") or {}
        number = queue_pull_request(group.get("head_ref"))
        sha = group.get("head_sha")
        if not isinstance(sha, str) or len(sha) != 40:
            raise trusted_audit.AuditError("Merge group head SHA is missing")
        return 0 if check(repo, number, status_sha=sha) else 1
    else:
        raise trusted_audit.AuditError("Unsupported event")
    return 0 if check(repo, number) else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (trusted_audit.AuditError, KeyError, TypeError, ValueError) as exc:
        print(f"CLA fatal: {exc}", file=sys.stderr)
        sys.exit(1)
