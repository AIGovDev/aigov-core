#!/usr/bin/env python3
"""Read-only, fail-closed CLA audit; never grants merge approval itself."""
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

import cla_corporate

API = "https://api.github.com"
ALLOWLIST = {("monikadvorackova", 95243292)}
# Maps each exempted bot login to its verified GitHub numeric account ID.
# Never use independent login/ID sets — a cross-paired login+ID must not be exempt.
BOT_IDENTITY_MAP = {
    "dependabot[bot]": 49699333,
    "github-actions[bot]": 41898282,
}
CONSENT = "I have read the CLA Document and I hereby sign the CLA"

class AuditError(Exception):
    pass

# Exact AI attribution trailers accepted as non-human metadata. Matching is
# exact after strip(): no wildcards, no model families, no lookalike addresses.
# Sonnet 4.6: docs/reports/cla-v2-ai-attribution-2026-11-18.md
# Haiku 5.5: docs/reports/cla-haiku-attribution-policy-2026-11-22.md (explicit human approval)
AI_ATTRIBUTION_TRAILERS = frozenset({
    "Co-authored-by: Claude Sonnet 4.6 <noreply@anthropic.com>",
    "Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>",
    "Co-authored-by: Claude Haiku 5.5 <noreply@anthropic.com>",
    "Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>",
})

def get(path):
    req = urllib.request.Request(API + path, headers={
        "Authorization": "Bearer " + os.environ["GH_TOKEN"],
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "aigov-cla-audit",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            return json.load(response)
    except (urllib.error.URLError, ValueError, KeyError) as exc:
        raise AuditError(f"GitHub API failed: {path}: {exc}") from exc

def pages(path):
    result = []
    for page in range(1, 1001):
        separator = "&" if "?" in path else "?"
        batch = get(f"{path}{separator}per_page=100&page={page}")
        if not isinstance(batch, list):
            raise AuditError("Unexpected paginated API response")
        result.extend(batch)
        if len(batch) < 100:
            return result
    raise AuditError("Pagination safety limit reached")

REST_COMMIT_CAP = 250
MAX_PR_COMMITS = 5000
GIT_BATCH = 50
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

def git(*args):
    try:
        result = subprocess.run(["git", *args], capture_output=True, text=True, timeout=300, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise AuditError("git unavailable for PR commit enumeration") from exc
    if result.returncode != 0:
        raise AuditError("git failed during PR commit enumeration")
    return result.stdout

def pr_shas(pr):
    base = (pr.get("base") or {}).get("sha") if isinstance(pr.get("base"), dict) else None
    head = (pr.get("head") or {}).get("sha") if isinstance(pr.get("head"), dict) else None
    return base, head

def range_commit_shas(number, base_sha, head_sha, expected_count):
    """Full commit list of base..head from the local history, in order. Fails closed on any mismatch."""
    if not (isinstance(base_sha, str) and SHA_RE.match(base_sha) and isinstance(head_sha, str) and SHA_RE.match(head_sha)):
        raise AuditError("PR base or head is not a full commit SHA")
    shallow = git("rev-parse", "--is-shallow-repository").strip() == "true"
    unshallow = ["--unshallow"] if shallow else []
    # The PR head ref must resolve to the head SHA the PR reports; the base must be present for the range.
    git("fetch", "--no-tags", "--quiet", *unshallow, "origin", f"refs/pull/{number}/head")
    if git("rev-parse", "FETCH_HEAD").strip() != head_sha:
        raise AuditError("PR head ref does not match the reported head commit")
    git("fetch", "--no-tags", "--quiet", "origin", base_sha)
    shas = git("rev-list", "--reverse", f"{base_sha}..{head_sha}").split()
    if len(shas) != expected_count or any(not SHA_RE.match(s) for s in shas):
        raise AuditError("Incomplete or capped PR commit enumeration")
    return shas

def graphql_commit_records(repo, shas):
    """Author identity and message for each commit, in REST-shaped records. Batched by alias; any missing commit fails closed."""
    owner, _, name = repo.partition("/")
    if not owner or not name or "/" in name:
        raise AuditError("Invalid repository name")
    records = []
    for start in range(0, len(shas), GIT_BATCH):
        chunk = shas[start:start + GIT_BATCH]
        if any(not SHA_RE.match(s) for s in chunk):
            raise AuditError("Invalid commit SHA")
        fields = "\n".join(
            f'c{i}: object(oid: "{sha}") {{ ... on Commit {{ message author {{ user {{ login databaseId }} }} }} }}'
            for i, sha in enumerate(chunk)
        )
        query = "query($owner: String!, $name: String!) {\n repository(owner: $owner, name: $name) {\n" + fields + "\n }\n}"
        data = graphql(query, {"owner": owner, "name": name})
        repository = data.get("repository") or {}
        for i in range(len(chunk)):
            node = repository.get(f"c{i}")
            if not isinstance(node, dict) or not isinstance(node.get("message"), str):
                raise AuditError("Commit unavailable for identity check")
            author = node.get("author") if isinstance(node.get("author"), dict) else {}
            user = author.get("user") if isinstance(author.get("user"), dict) else None
            record = {"commit": {"message": node["message"]}, "author": None}
            if user is not None:
                record["author"] = {"login": user.get("login"), "id": user.get("databaseId")}
            records.append(record)
    return records

def graphql(query, variables):
    req = urllib.request.Request(API + "/graphql", data=json.dumps({"query": query, "variables": variables}).encode(), method="POST", headers={
        "Authorization": "Bearer " + os.environ["GH_TOKEN"],
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "aigov-cla-audit",
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            body = json.load(response)
    except (urllib.error.URLError, ValueError, KeyError) as exc:
        raise AuditError(f"GitHub GraphQL failed: {exc}") from exc
    if not isinstance(body, dict) or body.get("errors"):
        raise AuditError("GitHub GraphQL returned an error")
    return body.get("data") or {}

def contributors(repo, number, expected_count=None, base_sha=None, head_sha=None):
    # The REST pull-commits endpoint is capped at 250 commits. Larger PRs (a staging-to-main promotion) are enumerated from
    # the local history of base..head and their authors looked up by SHA. Do not approve a PR whose complete commit
    # history cannot be enumerated.
    if expected_count is not None and (type(expected_count) is not int or expected_count < 1 or expected_count > MAX_PR_COMMITS):
        raise AuditError("PR commit count outside verifiable API range")
    if expected_count is not None and expected_count > REST_COMMIT_CAP:
        shas = range_commit_shas(number, base_sha, head_sha, expected_count)
        commits = graphql_commit_records(repo, shas)
    else:
        commits = pages(f"/repos/{repo}/pulls/{number}/commits")
        if len(commits) >= REST_COMMIT_CAP or (expected_count is not None and len(commits) != expected_count):
            raise AuditError("Incomplete or capped PR commit enumeration")
    if not commits:
        raise AuditError("PR has no commits")
    identities = {}
    for commit in commits:
        message = (commit.get("commit") or {}).get("message", "")
        if not isinstance(message, str):
            raise AuditError("Invalid commit message")
        for line in message.splitlines():
            stripped = line.strip()
            if not stripped.lower().startswith("co-authored-by:"):
                continue
            # AI tooling is not a legal contributor and cannot sign a CLA.
            # Only exact, known attribution trailers are non-human metadata.
            # Any other coauthor (including malformed, spoofed, or unknown
            # model-version variants) remains subject to manual identity verification.
            if stripped not in AI_ATTRIBUTION_TRAILERS:
                raise AuditError("Co-authored commit requires manual identity verification")
        author = commit.get("author")
        login = author.get("login") if isinstance(author, dict) else None
        if not isinstance(login, str) or not login:
            raise AuditError("Unmapped commit author; manual review required")
        uid = author.get("id")
        if type(uid) is not int or uid <= 0:
            raise AuditError("Missing GitHub numeric author ID")
        if login in identities and identities[login] != uid:
            raise AuditError("Conflicting GitHub author identity")
        identities[login] = uid
    return identities

def signatures(repo):
    path = urllib.parse.quote("signatures/version1/cla.json", safe="/")
    raw = get(f"/repos/{repo}/contents/{path}?ref=cla-signatures")
    import base64
    if raw.get("encoding") != "base64":
        raise AuditError("Unexpected signature encoding")
    try:
        document = json.loads(base64.b64decode(raw["content"]))
    except (ValueError, KeyError) as exc:
        raise AuditError("Corrupt signature store") from exc
    entries = document.get("signedContributors")
    if not isinstance(entries, list):
        raise AuditError("Invalid signature schema")
    signed = set()
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(item.get("id"), int) or not isinstance(item.get("comment_id"), int):
            raise AuditError("Malformed signature record")
        if item["id"] <= 0 or item["comment_id"] <= 0 or not item["name"].strip():
            raise AuditError("Invalid signature identity or evidence reference")
        pr_number = item.get("pullRequestNo")
        if type(pr_number) is not int or pr_number <= 0:
            raise AuditError("Missing signature source PR")
        comment = get(f"/repos/{repo}/issues/comments/{item['comment_id']}")
        author = comment.get("user") if isinstance(comment, dict) else None
        if (not isinstance(author, dict) or author.get("id") != item["id"]
                or not isinstance(author.get("login"), str)
                or author["login"].casefold() != item["name"].casefold()
                or comment.get("body") != CONSENT
                or comment.get("created_at") != item.get("created_at")
                or comment.get("updated_at") != comment.get("created_at")
                or not str(comment.get("html_url", "")).startswith(f"https://github.com/{repo}/pull/{pr_number}#issuecomment-")):
            raise AuditError("Signature comment evidence mismatch")
        signed.add((item["name"].casefold(), item["id"]))
    return signed

def audit(repo, number):
    pr = get(f"/repos/{repo}/pulls/{number}")
    if not isinstance(pr, dict):
        raise AuditError("Invalid PR API response")
    base_sha, head_sha = pr_shas(pr)
    names = contributors(repo, number, pr.get("commits"), base_sha, head_sha)
    submitter = pr.get("user") if isinstance(pr, dict) else None
    if not isinstance(submitter, dict) or not isinstance(submitter.get("login"), str) or type(submitter.get("id")) is not int or submitter["id"] <= 0:
        raise AuditError("Unmapped pull request submitter")
    login, uid = submitter["login"], submitter["id"]
    if login in names and names[login] != uid:
        raise AuditError("Conflicting PR submitter identity")
    names[login] = uid
    signed = signatures(repo)
    try:
        missing = sorted(
            login for login, uid in names.items()
            if (login.casefold(), uid) not in ALLOWLIST
            and not (login in BOT_IDENTITY_MAP and uid == BOT_IDENTITY_MAP[login])
            and (login.casefold(), uid) not in signed
            and not cla_corporate.approved(repo, login, uid, get)
        )
    except ValueError as exc:
        raise AuditError(str(exc)) from exc
    return {"approved": not missing, "authors": sorted(names), "unsigned": missing,
            "mode": "shadow-only", "legacy_signatures": True}

def main():
    try:
        repo = os.environ["GITHUB_REPOSITORY"]
        number = int(os.environ["PR_NUMBER"])
        result = audit(repo, number)
    except (AuditError, KeyError, ValueError) as exc:
        result = {"approved": False, "error": str(exc), "mode": "shadow-only"}
    print(json.dumps(result, sort_keys=True))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### CLA audit (not a required gate)\n\n```json\n" + json.dumps(result, indent=2) + "\n```\n")
    # The shadow job is deliberately informational until rollout review.
    return 0

if __name__ == "__main__":
    sys.exit(main())
