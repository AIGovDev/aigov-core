"""Synthetic smoke for a fresh, disposable local Camunda 8.9 instance."""

import argparse
import hashlib
import json
from pathlib import Path
import time
from urllib import error, request
from uuid import uuid4

from worker_fixture import observe


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LocalRuntime:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}/v2"
        self.http = request.build_opener(request.ProxyHandler({}), NoRedirect())

    def call(self, endpoint, payload=None, *, content_type="application/json"):
        data = json.dumps(payload).encode() if isinstance(payload, dict) else payload
        req = request.Request(self.base + endpoint, data=data,
                              headers={"Content-Type": content_type})
        try:
            with self.http.open(req, timeout=10) as response:
                return json.loads(response.read() or b"null")
        except error.HTTPError as exc:
            detail = exc.read(8192).decode(errors="replace")
            raise RuntimeError(f"{endpoint}: HTTP {exc.code}: {detail}") from exc

    def search(self, endpoint, key, **extra_filters):
        return self.call(f"/{endpoint}/search", {
            "filter": {"processInstanceKey": key, **extra_filters}
        })["items"]

    def jobs(self):
        return self.call("/jobs/activation", {
            "type": "aigov-observe-fixture", "worker": "aigov-local-smoke",
            "timeout": 30000, "maxJobsToActivate": 1, "requestTimeout": 500
        })["jobs"]

    def deploy(self, path):
        boundary = uuid4().hex
        model = path.read_bytes()
        header = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="resources"; filename="{path.name}"\r\n'
            "Content-Type: application/xml\r\n\r\n"
        ).encode()
        response = self.call("/deployments", header + model + f"\r\n--{boundary}--\r\n".encode(),
                             content_type=f"multipart/form-data; boundary={boundary}")
        definition, = [entry["processDefinition"] for entry in response["deployments"]]
        assert definition["processDefinitionId"] == "aigov_approval_and_observation"
        print(f"model_sha256={hashlib.sha256(model).hexdigest()}")
        return definition["processDefinitionKey"]


def wait_for(get, label, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := get():
            return result
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {label}")


def run_case(runtime, definition, label, decision, readback, expected):
    # A previous upstream decision (or an input value) is not the current task decision.
    key = runtime.call("/process-instances", {
        "processDefinitionKey": definition,
        "variables": {"approver_decision": "approved", "approval": "approved"},
    })["processInstanceKey"]
    task, = wait_for(lambda: runtime.search("user-tasks", key, elementId="Approve"), "native user task")
    assert task["state"] == "CREATED", task
    assert runtime.jobs() == [], "Observation must not activate before the user task completes"

    completion = {} if decision is None else {"approver_decision": decision}
    runtime.call(f"/user-tasks/{task['userTaskKey']}/completion", {"variables": completion})
    if expected is not None:
        job, = wait_for(runtime.jobs, "observation job")
        assert str(job["processInstanceKey"]) == key, job
        # The synthetic observer reads its test data out of band, not from task variables.
        runtime.call(f"/jobs/{job['jobKey']}/completion", {"variables": observe(readback)})

    end_id = "Finished" if expected is not None else "NotAttempted"
    finished, = wait_for(lambda: runtime.search("element-instances", key, elementId=end_id,
                                               state="COMPLETED"), f"{end_id} end event")
    assert finished["elementId"] == end_id
    vars_ = runtime.search("variables", key, name="verification_result")
    emitted = [json.loads(v["value"]) for v in vars_ if v["scopeKey"] == key]
    if expected is None:
        assert emitted == [], emitted
        assert runtime.search("element-instances", key, elementId="Observe") == []
        assert runtime.jobs() == [], "A denied or absent decision must not create an observation job"
    else:
        assert emitted == [expected], emitted
        worker_element, = runtime.search("element-instances", key, elementId="Observe")
        assert worker_element["state"] == "COMPLETED", worker_element
    print(f"{label}: {end_id}, {emitted[0] if emitted else 'no verification result'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080, help="Local disposable Camunda HTTP port")
    parser.add_argument("--disposable-local", required=True, action="store_true",
                        help="Confirm this is a fresh disposable local instance, not a tunnel")
    args = parser.parse_args()
    runtime = LocalRuntime(args.port)
    topology = runtime.call("/topology")
    print(f"camunda_version={topology.get('gatewayVersion', 'not-reported')}")
    definition = runtime.deploy(Path(__file__).with_name("approval-and-observation.bpmn"))
    for label, decision, readback, expected in (
        ("approve + resolved readback", "approved", "resolved", "OBSERVED_RESOLVED"),
        ("approve + pending readback", "approved", "pending", "OBSERVED_PENDING"),
        ("approve + missing readback", "approved", None, "UNKNOWN"),
        ("deny despite stale approval", "denied", "resolved", None),
        ("no decision despite stale approval", None, "resolved", None),
    ):
        run_case(runtime, definition, label, decision, readback, expected)


if __name__ == "__main__":
    main()
