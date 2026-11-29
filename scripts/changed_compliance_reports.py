#!/usr/bin/env python3
"""List substantive compliance reports changed between two Git revisions.

Historical reports may be updated during a repository namespace migration. Such
changes are not new audit reports and must not multiply the CI evidence run ID.
This filter ignores an existing report only when its contents are identical
after normalizing the retired/canonical product and repository-owner names and
trailing whitespace. All other report additions, edits, and deletions remain
in the output.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys


def normalize_namespace(text: str) -> str:
    """Normalize only the known repository and product namespace migration."""
    retired = "gov" + "ai"
    canonical = "ai" + "gov"
    text = re.sub(r"(?i)(?:monikadvorackova|aigovdev)", "AIGOVDEV", text)
    text = re.sub(
        rf"(?i)(?:{retired}|{canonical})(?:\s+core)?",
        "AIGOV",
        text,
    )
    return "\n".join(line.rstrip() for line in text.splitlines()).strip()


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        check=check,
    )


def changed_reports(base: str, head: str) -> list[str]:
    raw = _git("diff", "--name-only", "-z", base, head, "--", "docs/reports/**").stdout
    paths = [path.decode("utf-8") for path in raw.split(b"\0") if path]
    substantive: list[str] = []
    for path in paths:
        old = _git("show", f"{base}:{path}", check=False)
        new = _git("show", f"{head}:{path}", check=False)
        if old.returncode == 0 and new.returncode == 0:
            try:
                old_text = old.stdout.decode("utf-8")
                new_text = new.stdout.decode("utf-8")
            except UnicodeDecodeError:
                substantive.append(path)
                continue
            if normalize_namespace(old_text) == normalize_namespace(new_text):
                continue
        substantive.append(path)
    return substantive


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    try:
        print("\n".join(changed_reports(args.base, args.head)))
    except subprocess.CalledProcessError as exc:
        print(f"git command failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
