#!/usr/bin/env python3
"""Canonical, comparable description of a container image saved with `docker save`.

Reproducibility investigation (R08). For a saved image archive, writes:
  - manifest.json, and the image config (exact bytes, as stored),
  - for every layer, one line per tar entry with every field that can differ between two builds:
    name, type, mode, uid, gid, uname, gname, mtime, size, linkname, and the sha256 of the content,
  - the layer digest as recorded by the archive.

Two builds of the same source are reproducible only if these listings are identical entry by entry.
Use `compare` to show the first differing entries of two such outputs.

Standard library only. Reads untrusted archives: members are never extracted to disk, only read.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tarfile


def _entries(layer: tarfile.TarFile):
    for m in layer:
        content = ""
        if m.isfile():
            f = layer.extractfile(m)
            h = hashlib.sha256()
            if f is not None:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            content = h.hexdigest()
        yield {
            "name": m.name,
            "type": "dir" if m.isdir() else "file" if m.isfile() else "symlink" if m.issym() else "hardlink" if m.islnk() else str(m.type),
            "mode": oct(m.mode),
            "uid": m.uid,
            "gid": m.gid,
            "uname": m.uname,
            "gname": m.gname,
            "mtime": m.mtime,
            "size": m.size,
            "linkname": m.linkname,
            "sha256": content,
            "pax": {k: v for k, v in sorted((m.pax_headers or {}).items())},
        }


def describe(archive: str, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with tarfile.open(archive, "r") as top:
        names = top.getnames()
        manifest = json.loads(top.extractfile("manifest.json").read())
        config_name = manifest[0]["Config"]
        config_bytes = top.extractfile(config_name).read()
        with open(os.path.join(out_dir, "config.json"), "wb") as fh:
            fh.write(config_bytes)
        with open(os.path.join(out_dir, "manifest.json"), "wb") as fh:
            fh.write(json.dumps(manifest, indent=1, sort_keys=True).encode())
        layers = manifest[0]["Layers"]
        summary = []
        for i, layer_name in enumerate(layers, start=1):
            raw = top.extractfile(layer_name).read()
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            import io

            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as layer:
                lines = [json.dumps(e, sort_keys=True) for e in _entries(layer)]
            with open(os.path.join(out_dir, f"layer-{i:02d}.entries.jsonl"), "w") as fh:
                fh.write("\n".join(lines) + "\n")
            summary.append({"index": i, "layer_path": layer_name, "digest": digest, "entries": len(lines)})
        with open(os.path.join(out_dir, "layers.json"), "w") as fh:
            json.dump(summary, fh, indent=1)
    print(f"described {len(layers)} layers from {archive} into {out_dir}; members in archive: {len(names)}")


def compare(a_dir: str, b_dir: str, limit: int = 30) -> int:
    """Print the first differing entries per layer. Returns the number of differing layers."""
    a = json.load(open(os.path.join(a_dir, "layers.json")))
    b = json.load(open(os.path.join(b_dir, "layers.json")))
    differing = 0
    for la, lb in zip(a, b):
        same_digest = la["digest"] == lb["digest"]
        ea = open(os.path.join(a_dir, f"layer-{la['index']:02d}.entries.jsonl")).read().splitlines()
        eb = open(os.path.join(b_dir, f"layer-{lb['index']:02d}.entries.jsonl")).read().splitlines()
        if same_digest and ea == eb:
            print(f"layer {la['index']}: identical ({la['digest'][:19]}…)")
            continue
        differing += 1
        print(f"layer {la['index']}: DIFFERENT digest a={la['digest'][:19]}… b={lb['digest'][:19]}… entries a={len(ea)} b={len(eb)}")
        shown = 0
        for i in range(max(len(ea), len(eb))):
            x = ea[i] if i < len(ea) else None
            y = eb[i] if i < len(eb) else None
            if x != y:
                print("  a:", x)
                print("  b:", y)
                shown += 1
                if shown >= limit:
                    print("  … more differences not shown")
                    break
    ca = open(os.path.join(a_dir, "config.json"), "rb").read()
    cb = open(os.path.join(b_dir, "config.json"), "rb").read()
    print("config.json identical:" if ca == cb else "config.json DIFFERENT:", "" if ca == cb else "")
    return differing


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "describe":
        describe(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 4 and sys.argv[1] == "compare":
        sys.exit(1 if compare(sys.argv[2], sys.argv[3]) else 0)
    else:
        print("usage: image_forensics.py describe <image.tar> <out_dir> | compare <out_a> <out_b>")
        sys.exit(2)
