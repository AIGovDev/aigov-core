#!/usr/bin/env python3
"""Verify a JSONL ledger against an independently obtained tenant checkpoint."""
import argparse
import hashlib
import json
import re
import sys

DEFAULT_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = 1024 * 1024
MAX_RECORDS = 1_000_000


def verify(
    stream,
    expected_count,
    expected_hash,
    *,
    max_bytes=DEFAULT_MAX_BYTES,
    max_line_bytes=DEFAULT_MAX_LINE_BYTES,
):
    if (
        type(expected_count) is not int
        or expected_count < 0
        or expected_count > MAX_RECORDS
        or type(max_bytes) is not int
        or max_bytes < 1
        or type(max_line_bytes) is not int
        or max_line_bytes < 1
        or not isinstance(expected_hash, str)
        or not (
            re.fullmatch(r"[0-9a-f]{64}", expected_hash)
            or expected_count == 0 and expected_hash == "GENESIS"
        )
    ):
        raise ValueError("invalid checkpoint")
    previous = "GENESIS"
    count = 0
    total_bytes = 0
    lines = None if callable(getattr(stream, "readline", None)) else iter(stream)
    while True:
        # Bound each read before allocating a line from an untrusted export.
        if lines is None:
            line = stream.readline(max_line_bytes + 1)
        else:
            try:
                line = next(lines)
            except StopIteration:
                break
        if not line:
            break
        if len(line) > max_line_bytes:
            raise ValueError("record exceeds size limit")
        total_bytes += len(line)
        if total_bytes > max_bytes:
            raise ValueError("ledger exceeds size limit")
        if not line.endswith(b"\n"):
            raise ValueError("incomplete record")
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError("invalid record")
        event = record["event_json"]
        if not isinstance(event, str):
            raise ValueError("invalid event")
        if not isinstance(json.loads(event), dict):
            raise ValueError("invalid event")
        digest = hashlib.sha256((previous + "\n" + event).encode("utf-8")).hexdigest()
        if record["prev_hash"] != previous or record["record_hash"] != digest:
            raise ValueError("chain mismatch")
        previous = digest
        count += 1
        if count > expected_count:
            raise ValueError("unexpected additional record")
    if count != expected_count or previous != expected_hash:
        raise ValueError("checkpoint mismatch")
    return {"verified": True, "records": count, "head": previous}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ledger")
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    try:
        with open(args.ledger, "rb") as stream:
            print(json.dumps(verify(stream, args.count, args.head)))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("verification failed: " + type(error).__name__, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
