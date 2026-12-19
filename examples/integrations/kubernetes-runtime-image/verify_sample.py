"""Check the internal consistency of this fixture's saved, redacted CI report."""
import argparse
import json
import re
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(report):
    require(report["schema"] == 1 and report["mode"] == "report_only", "unexpected schema/mode")
    for flag in ("local_oci_manifest_integrity", "signed_input_binding_verified", "ledger_verified"):
        require(report[flag] is True, f"source run did not report {flag}")
    rows = report["observations"]
    expected = {"a": "MATCH", "b": "MISMATCH", "held": "UNKNOWN"}
    require(set(rows) == set(expected), "expected exactly A, B and held")
    approved = rows["a"]["fixture_manifest"]
    require(rows["b"]["fixture_manifest"] != approved, "A/B manifests must differ")
    require(rows["held"]["fixture_manifest"] == approved, "held fixture should be A")
    for case, verdict in expected.items():
        row = rows[case]
        fixture = row["fixture_manifest"]
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", fixture), f"{case}: bad manifest")
        require(row["approved_manifest"] == approved, f"{case}: wrong approval")
        require(row["approval_matches_fixture_manifest"] is (fixture == approved),
                f"{case}: wrong approval matching flag")
        provenance = row["build_provenance"]
        require(provenance["status"] == "VERIFIED"
                and provenance["predicate_type"] == "https://slsa.dev/provenance/v1"
                and provenance["subject_sha256"] == fixture, f"{case}: bad provenance binding")
        require(row["result"] == verdict, f"{case}: wrong verdict")
        if verdict == "UNKNOWN":
            require("observed_manifest" not in row and "evidence_type" not in row
                    and row["reason"] == "pod_identity_or_running_state_unavailable",
                    f"{case}: invented or unexpected evidence")
        else:
            require(row["observed_manifest"] == fixture
                    and row["evidence_type"] == "pod_status_manifest_reference",
                    f"{case}: wrong runtime binding")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", nargs="?", type=Path,
                        default=Path(__file__).with_name("sample-report.json"))
    args = parser.parse_args()
    try:
        verify(json.loads(args.sample.read_text(encoding="utf-8")))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"Offline report check failed: {exc}\n")
    print("Saved report is internally consistent: A=MATCH B=MISMATCH held=UNKNOWN.")
    print("No signatures, new builds, or running Pods were verified by this offline check.")
