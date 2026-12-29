#!/usr/bin/env python3
"""Generates contracts/argument-binding/vectors.json: the canonical argument binding shared by Rust and Python.

The binding of an operation is SHA-256 over the canonical JSON of its payload with exactly these keys removed:
`authorization`, `approval`, `authenticated_principal`, `authenticated_identity`, `authenticated_role`. Nothing else is excluded.
Canonical form: keys sorted at every level, compact separators, UTF-8 without escaping non-ASCII; numbers that are floats, or integers
outside [-2^63, 2^64-1], are refused (both implementations).

Expected canonical text is written by hand; the generator checks the Python reference against it before writing the file.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from aigov_py.canonical_json import canonical_bytes
from aigov_py.crypto_trust import payload_digest

OUT = ROOT / "contracts" / "argument-binding" / "vectors.json"
EXCLUDED = ["authorization", "approval", "authenticated_principal", "authenticated_identity", "authenticated_role"]


def operation_binding(payload: dict) -> str:
    """The binding as defined above: the reference used by the Python layer."""
    body = {k: v for k, v in payload.items() if k not in EXCLUDED}
    return payload_digest(body)


CASES = [
    {"name": "simple_arguments", "payload": {"path": "/tmp/report.txt", "mode": "write"},
     "canonical": '{"mode":"write","path":"/tmp/report.txt"}'},
    {"name": "key_order_does_not_change_the_binding", "payload": {"b": 1, "a": 2},
     "canonical": '{"a":2,"b":1}', "same_as": "key_order_reversed"},
    {"name": "key_order_reversed", "payload": {"a": 2, "b": 1}, "canonical": '{"a":2,"b":1}'},
    {"name": "nested_objects_sorted_at_every_level", "payload": {"z": {"y": [3, {"b": 1, "a": 2}]}, "a": None},
     "canonical": '{"a":null,"z":{"y":[3,{"a":2,"b":1}]}}'},
    {"name": "unicode_is_utf8_not_escaped", "payload": {"name": "Zoë"}, "canonical": '{"name":"Zoë"}'},
    {"name": "unicode_is_not_normalised", "payload": {"name": "Zoë"}, "canonical": '{"name":"Zoë"}',
     "note": "NFD input; it must not equal the NFC binding below"},
    {"name": "unicode_nfc_differs_from_nfd", "payload": {"name": "Zoë"}, "canonical": '{"name":"Zoë"}'},
    {"name": "escapes", "payload": {"s": "q\"b\\t\t\n"}, "canonical": '{"s":"q\\"b\\\\t\\t\\n"}'},
    {"name": "integer_bounds_accepted", "payload": {"lo": -9223372036854775808, "hi": 18446744073709551615},
     "canonical": '{"hi":18446744073709551615,"lo":-9223372036854775808}'},
    {"name": "boolean_and_null", "payload": {"t": True, "f": False, "n": None}, "canonical": '{"f":false,"n":null,"t":true}'},
    {"name": "excluded_keys_do_not_change_the_binding",
     "payload": {"path": "/tmp/report.txt", "mode": "write", "authorization": {"x": 1}, "approval": {"y": 2},
                 "authenticated_principal": "p", "authenticated_identity": "i", "authenticated_role": "executor"},
     "canonical": '{"mode":"write","path":"/tmp/report.txt"}', "same_as": "simple_arguments"},
    {"name": "a_non_reserved_extra_key_changes_the_binding",
     "payload": {"path": "/tmp/report.txt", "mode": "write", "extra": 1},
     "canonical": '{"extra":1,"mode":"write","path":"/tmp/report.txt"}'},
    {"name": "float_is_refused", "payload": {"x": 1.5}, "refuse": True},
    {"name": "nested_float_is_refused", "payload": {"x": {"y": [1, 2.0]}}, "refuse": True},
    {"name": "integer_above_u64_is_refused", "payload": {"x": 18446744073709551616}, "refuse": True},
    {"name": "integer_below_i64_is_refused", "payload": {"x": -9223372036854775809}, "refuse": True},
]


def main() -> None:
    bad = []
    out = []
    digests = {}
    for c in CASES:
        if c.get("refuse"):
            try:
                operation_binding(c["payload"])
                bad.append((c["name"], "accepted, expected refusal"))
            except ValueError:
                pass
            out.append({"name": c["name"], "payload": c["payload"], "expect": {"result": "refused"}})
            continue
        got_canon = canonical_bytes({k: v for k, v in c["payload"].items() if k not in EXCLUDED}).decode("utf-8")
        if got_canon != c["canonical"]:
            bad.append((c["name"], c["canonical"], got_canon))
        digest = operation_binding(c["payload"])
        digests[c["name"]] = digest
        out.append({"name": c["name"], "note": c.get("note", ""), "payload": c["payload"],
                    "expect": {"result": "binding", "canonical": c["canonical"],
                               "sha256": hashlib.sha256(c["canonical"].encode("utf-8")).hexdigest()}})
    # Equalities that must hold between cases, and the inequality that must hold for NFC against NFD.
    if digests["key_order_reversed"] != digests["key_order_does_not_change_the_binding"]:
        bad.append(("key order", "equal", "different"))
    if digests["excluded_keys_do_not_change_the_binding"] != digests["simple_arguments"]:
        bad.append(("excluded keys", "equal", "different"))
    if digests["unicode_is_not_normalised"] == digests["unicode_nfc_differs_from_nfd"]:
        bad.append(("nfc/nfd", "different", "equal"))
    if digests["a_non_reserved_extra_key_changes_the_binding"] == digests["simple_arguments"]:
        bad.append(("extra key", "different", "equal"))
    if bad:
        for b in bad:
            print("MISMATCH", b, file=sys.stderr)
        sys.exit(1)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"schema": "aigov.argument_binding_vectors.v1", "excluded_keys": EXCLUDED,
                               "cases": out}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} argument binding vectors to {OUT}")


if __name__ == "__main__":
    main()
