from __future__ import annotations

import json
from typing import Any


# Canonical JSON version. Version 1 wrote NaN, Infinity and -Infinity tokens, which are not JSON and
# are not interoperable with other canonicalizers. Version 2 refuses non-finite numbers instead. Output
# for every finite input is byte-identical in both versions.
CANONICAL_JSON_VERSION = 2


def canonical_dumps(obj: Any) -> str:
    """
    Deterministic JSON (canonical_json_v2):
    - sorted keys
    - no whitespace
    - UTF-8 safe
    - non-finite numbers (NaN, Infinity) are refused with ValueError
    """
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    return canonical_dumps(obj).encode("utf-8")
