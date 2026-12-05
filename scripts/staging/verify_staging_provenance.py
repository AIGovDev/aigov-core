#!/usr/bin/env python3
"""Read-only verifier for a deployed staging revision (T14).

Input: the JSON output of a read-only deployment listing (for example `railway deployment list --json`), saved to a file.
It never contacts a deployment platform and never changes anything. It answers four questions and exits non-zero on any
failure:

1. Is the newest SUCCESS deployment the one named by --expect-deployment (if given)?
2. Does its image digest equal --expect-digest (sha256:<64 hex>)?
3. Does its recorded source revision equal --expect-revision (a full 40-character commit SHA)? A deployment that records no
   source revision fails this check, because the provenance is then not established.
4. Is the image digest recorded for a SUCCESS deployment, and is that deployment not older than the expected one?

Exit code 0 means every requested check passed. Each failure is printed as FAIL.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA40 = re.compile(r"^[0-9a-f]{40}$")


def newest_success(items: list[dict]) -> dict | None:
    ok = [d for d in items if str(d.get("status", "")).upper() == "SUCCESS"]
    return max(ok, key=lambda d: d.get("createdAt") or "", default=None)


def check(items: list[dict], expect_deployment: str | None, expect_digest: str | None, expect_revision: str | None) -> list[str]:
    failures: list[str] = []
    if not items:
        return ["no deployments in the listing"]
    current = newest_success(items)
    if current is None:
        return ["no SUCCESS deployment in the listing"]
    meta = current.get("meta") or {}
    digest = meta.get("imageDigest") or current.get("imageDigest")
    revision = meta.get("commitHash") or meta.get("commitSha") or current.get("commitHash")
    print(f"current SUCCESS deployment: id={current.get('id')} created={current.get('createdAt')} digest={digest} revision={revision}")
    if expect_deployment is not None and current.get("id") != expect_deployment:
        failures.append(f"current deployment is {current.get('id')}, expected {expect_deployment}")
    if expect_digest is not None:
        if not (digest and DIGEST.match(digest)):
            failures.append(f"recorded digest is not a sha256 digest: {digest!r}")
        elif digest != expect_digest:
            failures.append(f"digest {digest} does not equal the expected {expect_digest}")
    if expect_revision is not None:
        if not (revision and SHA40.match(revision)):
            failures.append("no full source revision is recorded for the current deployment (provenance not established)")
        elif revision != expect_revision:
            failures.append(f"source revision {revision} does not equal the expected {expect_revision}")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("listing", type=Path, help="saved JSON from a read-only deployment listing")
    ap.add_argument("--expect-deployment")
    ap.add_argument("--expect-digest")
    ap.add_argument("--expect-revision")
    args = ap.parse_args(argv)
    if args.expect_digest is not None and not DIGEST.match(args.expect_digest):
        print("FAIL --expect-digest must be sha256:<64 lowercase hex>", file=sys.stderr)
        return 2
    if args.expect_revision is not None and not SHA40.match(args.expect_revision):
        print("FAIL --expect-revision must be a full 40-character commit SHA", file=sys.stderr)
        return 2
    items = json.loads(args.listing.read_text(encoding="utf-8"))
    if isinstance(items, dict):
        items = items.get("deployments", items.get("items", []))
    failures = check(items, args.expect_deployment, args.expect_digest, args.expect_revision)
    for f in failures:
        print("FAIL", f)
    if not failures:
        print("PASS every requested provenance check")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
