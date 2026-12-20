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


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mutate(source, destination, kind):
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(destination, "w") as dst:
        names = src.namelist()
        if names.count("audit_export.json") != 1:
            raise ValueError("fixture must contain exactly one audit_export.json")
        for name in names:
            if kind == "missing_export" and name == "audit_export.json":
                continue
            data = src.read(name)
            if kind == "changed_export_bytes" and name == "audit_export.json":
                # Preserve valid JSON; alter the manifest-bound bytes.
                data += b"\n "
            dst.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), data)


def evaluate(binary, bundle, trust, issuer, expected_accept):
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
        if proc.returncode == 0 and status == "success":
            flags = ("signature_verified", "canonical_bundle_digest_verified",
                     "manifest_complete", "all_manifest_hashes_match",
                     "all_evidence_references_resolve", "replay_validation_passed",
                     "schema_version_supported")
            observed = ("accept" if all(result.get(f) is True for f in flags)
                        and result.get("unsigned_dependency_detected") is False
                        else "error")
        elif proc.returncode == 1 and status != "success" and result.get("failures"):
            observed = "reject"
        else:
            observed = "error"
        return {"expected": "accept" if expected_accept else "reject",
                "observed": observed, "exit_code": proc.returncode,
                "result": result, "input_sha256": sha(bundle),
                "expected_issuer": issuer}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"expected": "accept" if expected_accept else "reject",
                "observed": "error", "error": str(exc),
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
        cases = [("intact", source, ISSUER, True),
                 ("wrong_expected_issuer", source, "not-the-demo-issuer", False)]
        for kind in ("changed_export_bytes", "missing_export"):
            path = Path(directory) / (kind + ".zip")
            mutate(source, path, kind)
            cases.append((kind, path, ISSUER, False))
        rows = [dict(case=name, zip_readable=zipfile.is_zipfile(path),
                     **evaluate(binary, path, trust, issuer, expected))
                for name, path, issuer, expected in cases]
    report = {"schema": "aigov.offline-verifier-challenge.v1",
              "revision": revision, "working_tree_dirty_before_run": dirty,
              "binary_sha256": sha(binary), "fixture_sha256": sha(source),
              "trust_sha256": sha(trust_file), "platform": platform.platform(),
              "python": platform.python_version(), "cases": rows,
              "all_expected": all(row["expected"] == row["observed"] for row in rows)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps({key: report[key] for key in ("schema", "all_expected")}))
    return 0 if report["all_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
