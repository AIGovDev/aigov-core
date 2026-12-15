#!/usr/bin/env python3
"""Rewrite a source distribution (.tar.gz) so that its bytes depend only on its contents.

uv build records the wall-clock time in tar entries and in the gzip header, so two builds of the same source differ. This script
rewrites the archive with fixed metadata: every entry's mtime is SOURCE_DATE_EPOCH, owner and group are 0 with empty names, file
modes are 0644 (files) or 0755 (directories), entries are sorted by name, and the gzip header has mtime 0 and no file name.
Member contents are copied unchanged.

Usage: SOURCE_DATE_EPOCH=<seconds> repack_sdist_deterministic.py <file.tar.gz>
"""

from __future__ import annotations

import gzip
import io
import os
import sys
import tarfile


def repack(path: str, epoch: int) -> None:
    with tarfile.open(path, "r:gz") as src:
        members = sorted(src.getmembers(), key=lambda m: m.name)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as dst:
            for m in members:
                info = tarfile.TarInfo(name=m.name)
                info.mtime = epoch
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if m.isdir():
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    dst.addfile(info)
                elif m.isfile():
                    info.type = tarfile.REGTYPE
                    info.mode = 0o644
                    info.size = m.size
                    dst.addfile(info, src.extractfile(m))
                else:
                    raise SystemExit(f"unsupported member type in sdist: {m.name}")
    raw = buffer.getvalue()
    tmp = path + ".tmp"
    with open(tmp, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            gz.write(raw)
    os.replace(tmp, path)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or "SOURCE_DATE_EPOCH" not in os.environ:
        print(__doc__)
        return 2
    repack(argv[0], int(os.environ["SOURCE_DATE_EPOCH"]))
    print(f"repacked {argv[0]} deterministically")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
