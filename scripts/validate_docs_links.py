#!/usr/bin/env python3
"""Check repository-local Markdown inline link destinations and tracked symlinks.

Fenced examples, external URLs and URL fragments are excluded.
"""

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"(?<!!)\[([^\]\n]+)\]\(([^\s)]+)\)|!\[([^\]\n]*)\]\(([^\s)]+)\)")
FENCE = re.compile(r"^\s*(```|~~~)")


def check_markdown(path: Path, root: Path) -> list[str]:
    errors = []
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            fence = (
                None
                if fence == marker.group(1)
                else marker.group(1)
                if fence is None
                else fence
            )
            continue
        if fence:
            continue
        for match in LINK.finditer(line):
            url = match.group(2) or match.group(4)
            parsed = urlsplit(url)
            if (
                parsed.scheme
                or parsed.netloc
                or not parsed.path
                or parsed.path.startswith("/")
            ):
                continue
            dest = path.parent / unquote(parsed.path)
            try:
                dest.resolve().relative_to(root.resolve())
            except ValueError:
                errors.append(
                    f"{path.relative_to(root)}:{number}: outside repository: {url}"
                )
                continue
            if not dest.exists():
                errors.append(f"{path.relative_to(root)}:{number}: missing: {url}")
    return errors


def main() -> int:
    listed = (
        subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
        )
        .decode()
        .split("\0")
    )
    errors = []
    for name in sorted(set(filter(None, listed))):
        path = ROOT / name
        if path.is_symlink() and not path.exists():
            errors.append(f"{name}: dangling symlink")
        elif path.suffix.lower() == ".md" and path.is_file():
            errors.extend(check_markdown(path, ROOT))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Repository Markdown links and symlinks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
