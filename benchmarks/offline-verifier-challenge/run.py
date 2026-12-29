#!/usr/bin/env python3
"""Exercise the real offline verifier on a controlled fixture and mutations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "examples/signed-audit-export-bundle"
ISSUER = "aigov-export-signer"

# Every mutation removes exactly one entry, or changes one entry's bytes and
# removes nothing. The removal map lets the runner prove both facts instead of
# trusting the writer.
MUTATION_REMOVALS = {
    "changed_export_bytes": None,
    "missing_export": "audit_export.json",
    "missing_manifest": "manifest.json",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def surviving_entry_bytes(source, mutated, removed, changed=()):
    """Prove a mutation left every entry it did not touch byte-identical."""
    changed = tuple(changed)
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(mutated) as dst:
        remaining = [name for name in src.namelist() if name != removed]
        actual = dst.namelist()
        survivors = [name for name in remaining if name not in changed]
        unchanged = actual == remaining and all(
            src.read(name) == dst.read(name) for name in survivors
        )
        removed_sha = hashlib.sha256(src.read(removed)).hexdigest() if removed else None
    return {
        "removed": removed,
        "removed_sha256": removed_sha,
        "changed": list(changed),
        "surviving_entries": len(survivors),
        "surviving_bytes_unchanged": unchanged,
    }


def mutate(source, destination, kind):
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(destination, "w") as dst:
        names = src.namelist()
        if names.count("audit_export.json") != 1:
            raise ValueError("fixture must contain exactly one audit_export.json")
        if names.count("manifest.json") != 1:
            raise ValueError("fixture must contain exactly one manifest.json")
        removed = MUTATION_REMOVALS.get(kind)
        for name in names:
            if kind == "missing_export" and name == "audit_export.json":
                continue
            if kind == "missing_manifest" and name == "manifest.json":
                continue
            data = src.read(name)
            if kind == "changed_export_bytes" and name == "audit_export.json":
                # Preserve valid JSON; alter the manifest-bound bytes.
                data += b"\n "
            dst.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), data)
    changed = ("audit_export.json",) if kind == "changed_export_bytes" else ()
    return surviving_entry_bytes(source, destination, removed, changed)


def evaluate(binary, bundle, trust, issuer, expected_accept, expected_failure=None, expected_status=None):
    env = dict(os.environ, AIGOV_POLICY_TRUST_ED25519_JSON=trust)
    try:
        proc = subprocess.run(
            [str(binary), "--json", "--expected-issuer-id", issuer, str(bundle)],
            env=env, capture_output=True, text=True, timeout=30, check=False
        )
        result = json.loads(proc.stdout)
        if not isinstance(result, dict):
            raise ValueError("verifier output is not an object")
        status = result.get("overall_status")
        if not isinstance(status, str) or not status:
            raise ValueError("missing overall_status")
        failures = result.get("failures")
        failure_codes = (
            [{"stage": item.get("stage"), "code": item.get("code")}
             for item in failures if isinstance(item, dict)]
            if isinstance(failures, list) else []
        )
        if proc.returncode == 0 and status == "success":
            flags = ("signature_verified", "canonical_bundle_digest_verified",
                     "manifest_complete", "all_manifest_hashes_match",
                     "all_evidence_references_resolve", "replay_validation_passed",
                     "schema_version_supported")
            observed = ("accept" if all(result.get(f) is True for f in flags)
                        and result.get("unsigned_dependency_detected") is False
                        else "error")
        elif (proc.returncode == 1 and status != "success" and failures
              and (expected_status is None or status == expected_status)):
            if expected_failure is None:
                observed = "reject"
            elif expected_failure in failure_codes:
                # A rejection is only a pass for this case when the observed
                # stage and code are the ones the contract names.
                observed = "reject"
            else:
                observed = "error"
        else:
            observed = "error"
        return {"expected": "accept" if expected_accept else "reject",
                "observed": observed, "exit_code": proc.returncode,
                "overall_status": status, "failure_codes": failure_codes,
                "result": result, "input_sha256": sha(bundle),
                "expected_issuer": issuer}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"expected": "accept" if expected_accept else "reject",
                "observed": "error", "error": str(exc),
                "overall_status": None, "failure_codes": [],
                "input_sha256": sha(bundle), "expected_issuer": issuer}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    source = FIXTURE / "demo.valid.zip"
    trust_file = FIXTURE / "trust-demo.json"
    trust = trust_file.read_text(encoding="utf-8")
    try:
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        dirty = bool(subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    except (OSError, subprocess.CalledProcessError):
        revision, dirty = None, None
    with tempfile.TemporaryDirectory(prefix="aigov-offline-") as directory:
        cases = [{"case": "intact", "path": source, "issuer": ISSUER, "accept": True},
                 {"case": "wrong_expected_issuer", "path": source,
                  "issuer": "not-the-demo-issuer", "accept": False}]
        mutations = (("changed_export_bytes", None),
                     ("missing_export", None),
                     # missing-manifest regression: the readable ZIP loses the
                     # manifest and only that, and must report manifest_missing
                     # at stage manifest, not merely exit nonzero.
                     ("missing_manifest", {"stage": "manifest", "code": "manifest_missing"}))
        for kind, expected_failure in mutations:
            path = Path(directory) / (kind + ".zip")
            mutation = mutate(source, path, kind)
            cases.append({"case": kind, "path": path, "issuer": ISSUER,
                          "accept": False, "expected_failure": expected_failure,
                          "expected_status": "incomplete_manifest" if kind == "missing_manifest" else None,
                          "mutation": mutation})
        rows = []
        for case in cases:
            row = {"case": case["case"],
                   "zip_readable": zipfile.is_zipfile(case["path"])}
            row.update(evaluate(binary, case["path"], trust, case["issuer"],
                                case["accept"], case.get("expected_failure"), case.get("expected_status")))
            if "mutation" in case:
                row["mutation"] = case["mutation"]
            if case.get("expected_failure"):
                row["expected_failure"] = case["expected_failure"]
            if case.get("expected_status"):
                row["expected_status"] = case["expected_status"]
            rows.append(row)
    report = {"schema": "aigov.offline-verifier-challenge.v1",
              "revision": revision, "working_tree_dirty_before_run": dirty,
              "binary_sha256": sha(binary), "fixture_sha256": sha(source),
              "trust_sha256": sha(trust_file), "platform": platform.platform(),
              "python": platform.python_version(), "cases": rows,
              "all_expected": all(row["expected"] == row["observed"] for row in rows)
              and all(row.get("mutation", {}).get("surviving_bytes_unchanged", True)
                      for row in rows)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps({key: report[key] for key in ("schema", "all_expected")}))
    return 0 if report["all_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
