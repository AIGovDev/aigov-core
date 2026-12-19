"""Assemble a dependency-free single-platform OCI fixture without a registry."""
import argparse
import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def descriptor(data, media):
    return {"digest": sha(data), "mediaType": media, "size": len(data)}


def prepare(probe, variant, dest):
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as archive:
        for path, data, mode in (("probe", probe, 0o755), ("variant", variant.encode(), 0o444)):
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), mode
            archive.addfile(info, io.BytesIO(data))
    raw = tar.getvalue()
    config = encode({
        "architecture": "amd64", "os": "linux",
        "config": {"Entrypoint": ["/probe"], "User": "65532:65532"},
        "rootfs": {"type": "layers", "diff_ids": [sha(raw)]},
        "history": [{"created_by": "runner-local synthetic fixture"}],
    })
    layer = gzip.compress(raw, mtime=0)
    manifest = encode({"schemaVersion": 2, "mediaType": MANIFEST,
                       "config": descriptor(config, CONFIG), "layers": [descriptor(layer, LAYER)]})
    dest.mkdir()
    for path, data in (("config.json", config), ("layer.tar.gz", layer), ("manifest.json", manifest)):
        (dest / path).write_bytes(data)
    print(f"{variant} OCI manifest {sha(manifest)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    opts = parser.parse_args()
    opts.output.mkdir()
    for variant in ("a", "b"):
        prepare(opts.probe.read_bytes(), variant, opts.output / variant)
