"""Append-only evidence log: one JSON record per line, each with the SHA-256 of the previous line (a hash chain)."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class Evidence:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = "0" * 64

    def write(self, kind: str, **fields) -> None:
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind, "prev": self.prev, **fields}
        line = json.dumps(record, sort_keys=True)
        self.prev = hashlib.sha256(line.encode()).hexdigest()
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    @staticmethod
    def verify(path: Path) -> bool:
        prev = "0" * 64
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record["prev"] != prev:
                return False
            prev = hashlib.sha256(line.encode()).hexdigest()
        return True
