"""Reconcile signed audit exports offline against an independently pinned inventory."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import shutil
import stat
import sys
from pathlib import Path

from aigov_py.audit_export_signing import (
    load_trust_from_env_json,
    verify_signed_audit_export,
)

SCHEMA = "aigov.customer_export_inventory.v1"
MANIFEST = "inventory.json"
MAX_EXPORT_BYTES = 8 * 1024 * 1024
MAX_BATCH_BYTES = 64 * 1024 * 1024
MAX_INVENTORY_BYTES = 1024 * 1024
MAX_ENTRIES = 200
FILE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json\Z", re.ASCII)


class Refused(Exception):
    """Fixed diagnostic codes; never print evidence or arbitrary paths."""


def must(condition, code):
    if not condition:
        raise Refused(code)


def byte_hash(data):
    return hashlib.sha256(data).hexdigest()


def is_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def pinned(data, expected, code):
    must(is_hash(expected) and hmac.compare_digest(byte_hash(data), expected), code)


def safe_read(path, limit, code):
    if not path.exists():
        raise Refused(code)
    must(stat.S_ISREG(path.lstat().st_mode), "NOT_REGULAR_FILE")
    with path.open("rb") as stream:
        read = stream.read(limit + 1)
    must(len(read) <= limit, "SIZE_LIMIT")
    return read


def unique_object(items):
    result = {}
    for key, value in items:
        must(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def reject_constant(_):
    raise Refused("NONSTANDARD_JSON_CONSTANT")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def inventory(raw, digest):
    pinned(raw, digest, "INVENTORY_PIN_MISMATCH")
    doc = decode(raw)
    must(isinstance(doc, dict) and set(doc) == {"schema", "scope_reference", "runs"},
         "BAD_INVENTORY")
    must(doc["schema"] == SCHEMA, "BAD_SCHEMA")
    ref = doc["scope_reference"]
    must(isinstance(ref, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", ref),
         "BAD_SCOPE_REFERENCE")
    rows = doc["runs"]
    must(isinstance(rows, list) and 1 <= len(rows) <= MAX_ENTRIES, "BAD_RUN_COUNT")
    paths = {}
    ids = set()
    for entry in rows:
        must(isinstance(entry, dict) and set(entry) == {"file", "run_id", "sha256"},
             "BAD_INVENTORY_ROW")
        name, run_id, digest = entry["file"], entry["run_id"], entry["sha256"]
        must(isinstance(name, str) and FILE_PATTERN.fullmatch(name) and name != MANIFEST,
             "BAD_FILE_NAME")
        must(isinstance(run_id, str) and run_id.strip() == run_id and
             1 <= len(run_id) <= 256 and run_id.isprintable(), "BAD_RUN_ID")
        must(name not in paths and run_id not in ids, "DUPLICATE_RUN_OR_FILE")
        must(is_hash(digest), "BAD_EXPORT_DIGEST")
        paths[name] = (run_id, digest)
        ids.add(run_id)
    return paths


def reconcile(directory, expected, trusted_keys):
    must(directory.is_dir() and not directory.is_symlink(), "BAD_EXPORT_DIRECTORY")
    actual = {p.name for p in directory.iterdir()}
    must(actual == expected.keys(), "MISSING_OR_UNEXPECTED_EXPORT")
    validated = {}
    total = 0
    for name in sorted(expected):
        run_id, digest = expected[name]
        data = safe_read(directory / name, MAX_EXPORT_BYTES, "EXPORT_MISSING")
        pinned(data, digest, "EXPORT_PIN_MISMATCH")
        total += len(data)
        must(total <= MAX_BATCH_BYTES, "BATCH_SIZE_LIMIT")
        export = decode(data)
        must(isinstance(export, dict), "BAD_EXPORT_JSON")
        try:
            verified = verify_signed_audit_export(export, trust=trusted_keys)
        except Exception as error:
            # Do not echo verifier messages: export bodies and credentials must remain private.
            raise Refused("SIGNATURE_OR_INTEGRITY_REFUSED") from error
        must(verified.run_id == run_id, "SIGNED_RUN_ID_MISMATCH")
        validated[name] = data
    return validated


def package(source, raw_inventory, files):
    output = source.output
    must(not output.resolve().is_relative_to(source.exports.resolve()), "OUTPUT_INSIDE_SOURCE")
    must(not output.exists() and not output.is_symlink(), "OUTPUT_ALREADY_EXISTS")
    output.mkdir(mode=0o700)
    try:
        (output / MANIFEST).write_bytes(raw_inventory)
        exports = output / "exports"
        exports.mkdir(mode=0o700)
        for path, data in files.items():
            (exports / path).write_bytes(data)
    except OSError:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    collect = commands.add_parser("collect", help="Validate scope and write a new offline package")
    collect.add_argument("--inventory", type=Path, required=True)
    collect.add_argument("--exports", type=Path, required=True)
    collect.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify", help="Validate an existing package offline")
    verify.add_argument("--package", type=Path, required=True)
    for p in (collect, verify):
        p.add_argument("--inventory-sha256", required=True,
                       help="Digest supplied through a channel independent of the export package")
        p.add_argument("--trust", type=Path, required=True, help="Independently trusted JSON keys")
        p.add_argument("--trust-sha256", required=True, help="Independent pin for the key store bytes")
    args = parser.parse_args()
    try:
        trust_raw = safe_read(args.trust, MAX_INVENTORY_BYTES, "TRUST_FILE_MISSING")
        pinned(trust_raw, args.trust_sha256, "TRUST_PIN_MISMATCH")
        decode(trust_raw)
        trust_keys = tuple(load_trust_from_env_json(trust_raw.decode("utf-8")))
        must(bool(trust_keys), "EMPTY_TRUST_STORE")
        if args.action == "verify":
            root = args.package
            must(root.is_dir() and not root.is_symlink() and
                 {p.name for p in root.iterdir()} == {MANIFEST, "exports"}, "BAD_PACKAGE_LAYOUT")
            inv_path, exports = root / MANIFEST, root / "exports"
        else:
            inv_path, exports = args.inventory, args.exports
        inv_bytes = safe_read(inv_path, MAX_INVENTORY_BYTES, "INVENTORY_MISSING")
        expected = inventory(inv_bytes, args.inventory_sha256)
        collected = reconcile(exports, expected, trust_keys)
        if args.action == "collect":
            package(args, inv_bytes, collected)
        print(json.dumps({"status": "MATCHED_PINNED_INVENTORY", "verified_run_count": len(collected),
                          "tenant_completeness_claimed": False}, sort_keys=True))
    except Refused as error:
        print(json.dumps({"status": "REFUSED", "code": str(error)}), file=sys.stderr)
        return 2
    except (OSError, ValueError, UnicodeError, TypeError):
        print(json.dumps({"status": "REFUSED", "code": "INVALID_INPUT_OR_READ_ERROR"}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
