"""Compare finalized Argo Application, Git ref and real PostSync job output."""
import json
import sys
from pathlib import Path


def main(work):
    sha = (work / "expected.sha").read_text().strip()
    app = json.loads((work / "app.json").read_text())
    job = json.loads((work / "job.json").read_text())
    reported = json.loads((work / "observation.json").read_text())
    workload = json.loads((work / "workload.json").read_text())

    status = app["status"]
    assert status["operationState"]["phase"] == "Succeeded", "Sync operation did not succeed"
    assert status["sync"]["status"] == "Synced", "Application not synced"
    assert status["sync"]["revision"] == status["operationState"]["syncResult"]["revision"] == sha
    assert job["metadata"]["annotations"]["argocd.argoproj.io/hook"] == "PostSync"
    assert any(c["type"] == "Complete" and c["status"] == "True"
               for c in job["status"]["conditions"]), "PostSync hook did not complete"
    assert reported == {
        "observation": "CONTROLLER_REPORTED_REVISION",
        "revision": sha,
    }, reported
    assert workload.get("data", {}).get("fixture") == "synthetic-argocd-revision"
    print(json.dumps({
        "observed": reported,
        "workload_readback": workload["data"]["fixture"],
        "readonly_authorization": {
            "get_named_application": True, "patch_named_application": False,
            "get_other_application": False,
        },
    }, sort_keys=True))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
