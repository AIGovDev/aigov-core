"""Small offline interoperability reference. Authenticity is delegated to AIGov Core."""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

SCHEMA = "aigov.audit_export.v1"
DIGESTS = ("bundle_sha256", "events_content_sha256")
COLUMNS = ("schema_version", "run_id", "policy_version", "environment",
           *DIGESTS, "decision_verdict", "change_id")
LABELS = {
    "INPUT_UNAVAILABLE": "Local file is missing or unreadable.",
    "INVALID_JSON": "JSON is malformed, ambiguous or not UTF-8.",
    "INVALID_SHAPE": "Required fields do not match the interoperability profile.",
    "UNSUPPORTED_SCHEMA": "The declared envelope schema is unsupported.",
    "UNSIGNED": "No signature record was supplied.",
    "TRUST_UNAVAILABLE": "No usable external trust configuration was supplied.",
    "UNKNOWN_ISSUER": "None of the claimed issuers has a configured trust entry.",
    "SIGNED_EVIDENCE_REJECTED": "Core rejected signature, integrity or key lifecycle.",
    "VERIFIER_UNAVAILABLE": "The pinned Core verifier could not be imported.",
    "INVALID_INVENTORY": "Inventory is malformed or has duplicate identifiers.",
    "DUPLICATE_EVIDENCE": "More than one accepted export has the same run ID.",
    "EVENT_NOT_FOUND": "The verified export does not have exactly one such event.",
    "MISSING_EVIDENCE": "No verified export matches an inventory entry.",
}


class Problem(Exception):
    def __init__(self, code: str, **context):
        self.payload = {"code": code, "reason": LABELS[code], **context}
        super().__init__(code)


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def decode(raw):
    def invalid_constant(_):
        raise ValueError("nonfinite number")
    try:
        return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Problem("INVALID_JSON") from None


def read(path):
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        raise Problem("INPUT_UNAVAILABLE") from None
    except UnicodeError:
        raise Problem("INVALID_JSON") from None


def profile(doc):
    """Shape checks only. This function intentionally imports no verifier."""
    if not isinstance(doc, dict):
        raise Problem("INVALID_SHAPE", field="root")
    if doc.get("schema_version") != SCHEMA:
        raise Problem("UNSUPPORTED_SCHEMA")
    for group in ("run", "evidence_hashes", "decision"):
        if not isinstance(doc.get(group), dict):
            raise Problem("INVALID_SHAPE", field=group)
    for key, value in {
        "run.run_id": doc["run"].get("run_id"), "policy_version": doc.get("policy_version"),
        "environment": doc.get("environment"), "decision.verdict": doc["decision"].get("verdict"),
    }.items():
        if not isinstance(value, str) or not value.strip():
            raise Problem("INVALID_SHAPE", field=key)
    for key in DIGESTS:
        value = doc["evidence_hashes"].get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
            raise Problem("INVALID_SHAPE", field=f"evidence_hashes.{key}")
    if not isinstance(doc.get("evidence_events"), list):
        raise Problem("INVALID_SHAPE", field="evidence_events")
    for event in doc["evidence_events"]:
        if not isinstance(event, dict):
            raise Problem("INVALID_SHAPE", field="evidence_events[]")
    signatures = doc.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise Problem("UNSIGNED")
    # Require exclusively v2/v3 to avoid accepting an envelope via its legacy
    # signature, which does not bind the same whole-document fields.
    for row in signatures:
        if (not isinstance(row, dict) or type(row.get("payload_version")) is not int
                or row["payload_version"] not in (2, 3)
                or row.get("kind") != "ed25519"
                or not isinstance(row.get("issuer_id"), str)
                or not row["issuer_id"].strip()):
            raise Problem("INVALID_SHAPE", field="signatures[]")
    return doc


def core_and_trust(path):
    try:
        from aigov_py.audit_export_signing import load_trust_from_env_json, verify_signed_audit_export
    except ImportError:
        raise Problem("VERIFIER_UNAVAILABLE") from None
    try:
        # Use the same strict JSON rules for caller-controlled anchors.
        trust = load_trust_from_env_json(json.dumps(decode(read(path))))
        if not trust:
            raise ValueError("empty trust")
    except (Problem, ValueError, TypeError, KeyError, AttributeError):
        raise Problem("TRUST_UNAVAILABLE") from None
    return verify_signed_audit_export, list(trust)


def verify(doc, core):
    doc = profile(doc)
    verifier, trust = core
    issuers = {a.issuer_id for a in trust}
    if not any(row["issuer_id"].strip() in issuers for row in doc["signatures"]):
        raise Problem("UNKNOWN_ISSUER")
    try:
        result = verifier(doc, trust=trust).as_dict()
    except Exception:  # Fail closed; do not leak untrusted upstream exception text.
        raise Problem("SIGNED_EVIDENCE_REJECTED") from None
    return result


def dump(value, stream=None):
    print(json.dumps(value, ensure_ascii=True, sort_keys=True), file=stream or sys.stdout)


def jsonl(path, core=None, *, allow_empty=False):
    """Validate every line (including empty ones); accumulate errors before output."""
    # Split bytes on LF so invalid UTF-8 is attributed to the actual input row.
    try:
        raw = path.read_bytes()
    except OSError:
        raise Problem("INPUT_UNAVAILABLE") from None
    if allow_empty and raw == b"":
        return [], []
    pieces = raw.split(b"\n")
    if not pieces[-1]:
        pieces.pop()
    if not pieces:
        raise Problem("INVALID_JSON", line=1)
    results, errors = [], []
    for line, value in enumerate(pieces, 1):
        try:
            doc = profile(decode(value.decode("utf-8")))
            results.append((line, verify(doc, core) if core else doc))
        except UnicodeError:
            errors.append({"line": line, **Problem("INVALID_JSON").payload})
        except Problem as exc:
            errors.append({"line": line, **exc.payload})
    return results, errors


def inventory(path):
    rows = decode(read(path))
    if not isinstance(rows, list) or not rows:
        raise Problem("INVALID_INVENTORY")
    by_run, seen_changes = {}, set()
    for row in rows:
        if not isinstance(row, dict):
            raise Problem("INVALID_INVENTORY")
        run_id, change_id, month = (row.get(k) for k in ("run_id", "change_id", "month"))
        if (not all(isinstance(s, str) and s.strip() and s == s.strip()
                    for s in (run_id, change_id, month))
                or not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month)
                or run_id in by_run or change_id in seen_changes):
            raise Problem("INVALID_INVENTORY")
        by_run[run_id] = {"change_id": change_id, "month": month}
        seen_changes.add(change_id)
    return by_run


def csv_cell(value):
    # Excel may treat formula-leading identifiers as instructions. Keep input
    # strings as text and neutralize any leading spreadsheet formula marker.
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("validate", "validate-jsonl", "diff", "csv", "record", "month", "codes"):
        cmd = modes.add_parser(mode)
        if mode == "codes":
            continue
        cmd.add_argument("input", type=Path)
        if mode in {"diff", "csv", "record", "month"}:
            cmd.add_argument("--trust", required=True, type=Path)
        if mode == "diff":
            cmd.add_argument("second", type=Path)
        if mode == "record":
            cmd.add_argument("event_id")
        if mode == "csv":
            cmd.add_argument("--inventory", type=Path)
        if mode == "month":
            cmd.add_argument("month", help="YYYY-MM")
            cmd.add_argument("--inventory", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "codes":
            dump(LABELS)
            return 0
        if args.mode == "validate":
            profile(decode(read(args.input)))
            dump({"shape_valid": True, "verified": False})
            return 0
        if args.mode == "validate-jsonl":
            rows, errors = jsonl(args.input)
            dump({"shape_valid_rows": len(rows), "verified": False, "errors": errors})
            return int(bool(errors))
        core = core_and_trust(args.trust)
        if args.mode == "diff":
            left = verify(decode(read(args.input)), core)
            right = verify(decode(read(args.second)), core)
            keys = ("run_id", "environment", "policy_version", "decision_verdict")
            dump({key: {"before": left[key], "after": right[key]}
                  for key in keys if left[key] != right[key]})
            return 0
        if args.mode == "record":
            doc = decode(read(args.input))
            result = verify(doc, core)
            matches = [event for event in doc["evidence_events"]
                       if event.get("event_id") == args.event_id]
            if len(matches) != 1:
                raise Problem("EVENT_NOT_FOUND")
            dump({"run_id": result["run_id"], "event": matches[0],
                  "complete_envelope_verified": True, "standalone_proof": False})
            return 0
        rows, errors = jsonl(args.input, core, allow_empty=args.mode == "month")
        if errors:
            dump({"errors": errors}, sys.stderr)
            return 1
        verified = {}
        for line, row in rows:
            if row["run_id"] in verified:
                raise Problem("DUPLICATE_EVIDENCE", line=line)
            verified[row["run_id"]] = row
        mapping = inventory(args.inventory) if args.inventory else {}
        if args.mode == "month":
            if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", args.month):
                raise Problem("INVALID_INVENTORY")
            expected = {key: value for key, value in mapping.items() if value["month"] == args.month}
            missing = [{"run_id": key, "change_id": value["change_id"], "code": "MISSING_EVIDENCE"}
                       for key, value in sorted(expected.items()) if key not in verified]
            dump({"month": args.month, "expected": len(expected),
                  "verified": len(expected)-len(missing), "missing": missing})
            return int(bool(missing))
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=COLUMNS)
        writer.writeheader()
        for key, row in verified.items():
            selected = {c: row[c] for c in COLUMNS if c != "change_id"}
            selected["change_id"] = mapping.get(key, {}).get("change_id", "")
            writer.writerow({k: csv_cell(v) for k, v in selected.items()})
        sys.stdout.write(output.getvalue())
        return 0
    except Problem as exc:
        dump({"errors": [exc.payload]}, sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
