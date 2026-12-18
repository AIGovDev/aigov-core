"""Check controller-observed revisions and the actual event delivered to the fixture."""

import json
import subprocess
import sys
from pathlib import Path

SOURCE = "Kustomization/flux-system/aigov-flux-live"
RELEASE = "synthetic-release-fixture"


def info_event(event):
    return (
        event.get("severity") == "info"
        and event.get("reportingController") == "kustomize-controller"
    )


def main(work):
    sha = (work / "expected.sha").read_text().strip()
    src = json.loads((work / "git.json").read_text())
    applied = json.loads((work / "applied.json").read_text())
    workload = json.loads((work / "workload.json").read_text())
    source_revision = src["status"]["artifact"]["revision"]
    applied_revision = applied["status"]["lastAppliedRevision"]
    if not source_revision.endswith(f":{sha}") or source_revision != applied_revision:
        raise SystemExit("Source and applied revisions do not match the pinned PR commit")
    if workload.get("data", {}).get("fixture") != RELEASE:
        raise SystemExit("The expected synthetic ConfigMap was not observed")

    release_map = work / "release-map.json"
    release_map.write_text(json.dumps({SOURCE: {applied_revision: RELEASE}}))
    unknown_map = work / "unknown-map.json"
    unknown_map.write_text("{}")
    mapper = Path(__file__).resolve().parents[2] / "observer.py"

    def classify(event, mapping):
        call = subprocess.run(
            [sys.executable, str(mapper), "flux", "-", str(mapping)],
            input=json.dumps(event), text=True, capture_output=True, check=True,
        )
        return json.loads(call.stdout)

    for line in (work / "events.jsonl").read_text().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or not info_event(event):
            continue
        good = classify(event, release_map)
        if good.get("release_id") != RELEASE:
            continue
        unknown = classify(event, unknown_map)
        if unknown.get("observation") != "UNKNOWN" or unknown.get("reason") != "unmapped_revision":
            raise ValueError(f"Unexpected result without a release mapping: {unknown}")
        print(json.dumps({
            "matched": good,
            "without_release_mapping": unknown,
            "read_back_workload": RELEASE,
            "expected_git_commit": sha,
        }, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
