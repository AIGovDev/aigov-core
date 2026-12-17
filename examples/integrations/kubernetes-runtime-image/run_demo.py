"""Report-only observation of fresh named containers in a disposable kind fixture."""
import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import Request, urlopen

from aigov_py.trusted import Decision, Integration, IntegrationConfig, Tool, migrate, start_core, stop_core
from aigov_py.trusted.tools import args_binding_hash

API = "http://127.0.0.1:5001"
REPO = "localhost:5001/aigov-fixture"
CONTEXT = "kind-aigov-runtime-local"
NODE = "aigov-runtime-local-control-plane"
NS = "aigov-runtime-observation"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
DIGEST = r"sha256:[a-f0-9]{64}"
TOOL = "declare_expected_manifest"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def registry(path, method="GET", data=None, headers=None):
    url = urljoin(API, path)
    if urlsplit(url).netloc not in {"127.0.0.1:5001", "localhost:5001"}:
        raise RuntimeError("registry operation not loopback")
    with urlopen(Request(url, data, headers or {}, method=method), timeout=30) as reply:
        return reply.read(), reply.headers


def blob(data, media):
    digest = sha(data)
    _, hdr = registry("/v2/aigov-fixture/blobs/uploads/", "POST", b"")
    location = hdr["Location"]
    connector = "&" if "?" in location else "?"
    registry(location + connector + "digest=" + quote(digest), "PUT", data,
             {"Content-Type": "application/octet-stream"})
    return {"digest": digest, "mediaType": media, "size": len(data)}


def publish_fixture(probe, variant):
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as archive:
        for path, data, mode in (("probe", probe, 0o755), ("variant", variant.encode(), 0o444)):
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), mode
            archive.addfile(info, io.BytesIO(data))
    raw = tar.getvalue()
    config = blob(encode({
        "architecture": "amd64", "os": "linux",
        "config": {"Entrypoint": ["/probe"], "User": "65532:65532"},
        "rootfs": {"type": "layers", "diff_ids": [sha(raw)]},
        "history": [{"created_by": "runner-local synthetic fixture"}],
    }), CONFIG)
    layer = blob(gzip.compress(raw, mtime=0), LAYER)
    manifest = encode({"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": [layer]})
    digest = sha(manifest)
    registry("/v2/aigov-fixture/manifests/" + variant, "PUT", manifest,
             {"Content-Type": MANIFEST})
    actual, _ = registry("/v2/aigov-fixture/manifests/" + digest, headers={"Accept": MANIFEST})
    if sha(actual) != digest or actual != manifest:
        raise RuntimeError("local OCI registry did not return the exact immutable manifest")
    return digest, config["digest"]


def kubectl(*args, input=None):
    return subprocess.run(
        ["kubectl", "--context", CONTEXT, "-n", NS, *args], input=input, text=True,
        check=True, capture_output=True, timeout=120
    ).stdout


def cri(*args):
    return json.loads(subprocess.run(
        ["docker", "exec", NODE, "crictl", *args], text=True,
        check=True, capture_output=True, timeout=20
    ).stdout)


def observe(pod, expected_uid, approved, known):
    """No Pod-spec fallback. Accept known manifest reference or verified unique config mapping."""
    meta = pod.get("metadata", {})
    status = pod.get("status", {})
    rows = [r for r in status.get("containerStatuses", []) if r.get("name") == "probe"]
    report = {"result": "UNKNOWN", "pod_uid": meta.get("uid"), "approved_manifest": approved}
    if (meta.get("uid") != expected_uid or meta.get("deletionTimestamp")
            or status.get("phase") != "Running" or len(rows) != 1):
        return {**report, "reason": "pod_identity_or_running_state_unavailable"}
    row = rows[0]
    if row.get("ready") is not True or "running" not in row.get("state", {}):
        return {**report, "reason": "named_container_not_ready"}
    identity = row.get("imageID", "").removeprefix("docker-pullable://").removeprefix("containerd://")
    container = row.get("containerID", "")
    report.update({"raw_runtime_image_id": row.get("imageID"), "container_id": container})
    canonical = re.fullmatch(re.escape(REPO) + "@(" + DIGEST + ")", identity)
    if canonical and canonical[1] in known:
        observed, method = canonical[1], "pod_status_manifest_reference"
    else:
        if not re.fullmatch(DIGEST, identity) or not re.fullmatch(r"containerd://[a-f0-9]{64}", container):
            return {**report, "reason": "unsupported_runtime_identity"}
        # Cross-check the live CRI container, then its image record. Never derive
        # actual identity from spec.image, status.image, or a requested Pod name.
        try:
            live = cri("inspect", container.removeprefix("containerd://"))["status"]
            ref = live["imageRef"].removeprefix("containerd://")
            if live.get("state") != "CONTAINER_RUNNING" or (
                ref != identity and not ref.startswith(REPO + "@")
            ):
                return {**report, "reason": "cri_container_identity_unconfirmed"}
            image = cri("inspecti", identity)["status"]
        except (subprocess.SubprocessError, KeyError, ValueError):
            return {**report, "reason": "cri_image_observation_unavailable"}
        if image.get("id") != identity:
            return {**report, "reason": "cri_image_config_unconfirmed"}
        candidates = {
            match[1] for ref in image.get("repoDigests", [])
            if (match := re.fullmatch(re.escape(REPO) + "@(" + DIGEST + ")", ref))
        }
        if len(candidates) != 1:
            return {**report, "reason": "cri_manifest_mapping_ambiguous"}
        observed = next(iter(candidates))
        if known.get(observed) != identity:
            return {**report, "reason": "registry_config_relation_unverified"}
        method = "cri_config_to_verified_oci_manifest"
    return {**report, "result": "MATCH" if observed == approved else "MISMATCH",
            "observed_manifest": observed, "evidence_type": method}


def create_and_observe(name, image, approved, known, *, ready):
    spec = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "containers": [{
            "name": "probe", "image": image, "imagePullPolicy": "Always",
            "securityContext": {
                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
            },
        }],
    }
    if not ready:
        spec["schedulingGates"] = [{"name": "aigov.example/observation-only"}]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}
    created = json.loads(kubectl("create", "-f", "-", "-o", "json", input=json.dumps(pod)))
    uid = created["metadata"]["uid"]
    if ready:
        kubectl("wait", "--for=condition=Ready", "pod/" + name, "--timeout=80s")
    current = json.loads(kubectl("get", "pod", name, "-o", "json"))
    return observe(current, uid, approved, known)


def core_approval(binary, db, root, approved):
    config = IntegrationConfig(
        tenant="kube-observation-demo", policy_id="kube-observation-demo",
        tools=(Tool(TOOL, "manifest:compare", "write", resource_key="target"),),
        approvers={"lead": "lead@example.test"}, agent_identity="agent:kube-observation",
        executor_identity="executor:kube-observation",
    )
    state = root / "core"
    core_run, prefix = start_core(config, state, port=18591, mode="binary",
                                  binary=binary, database_url=db)
    try:
        exec_dir = root / "executor"
        exec_dir.mkdir()
        migrate(exec_dir / "executor.sqlite", backup_dir=None)
        def refuse_execution(*_):
            raise RuntimeError("report-only fixture does not execute Core tools")

        core = Integration(config, core_run.core_url, json.loads(core_run.state_file.read_text()),
                           exec_dir, refuse_execution)
        args = {"target": "synthetic-probe", "manifest_digest": approved}
        call_id = "synthetic-approved-manifest"
        req = core.request_approval(TOOL, args, call_id)
        if req.decision is not Decision.ALLOW or not req.event_id or req.authorization:
            raise RuntimeError("Core did not record approval request")
        approval = core.approve("lead", req, TOOL, args, call_id)
        if approval.decision is not Decision.ALLOW or not approval.event_id:
            raise RuntimeError("Core did not record fixture approval")
        auth = core.call(TOOL, args, call_id, approval.event_id)
        if auth.decision is not Decision.ALLOW or not auth.authorization:
            raise RuntimeError("Core did not issue signed authorization")
        payload = auth.authorization["payload"]
        if payload.get("args_binding_hash") != args_binding_hash(config.tool(TOOL), args):
            raise RuntimeError("signed authorization did not bind approved manifest input")
        checks = core.verify([auth.authorization])
        if not checks or not all(c["ok"] for c in checks):
            raise RuntimeError("Core evidence verification failed")
        return {"source": "synthetic_core_approval", "approval_event_id": approval.event_id,
                "signed_input_binding_verified": True, "ledger_verified": True}
    finally:
        stop_core(state, prefix)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    opt = parser.parse_args()
    db = urlsplit(opt.database_url)
    if db.scheme not in {"postgres", "postgresql"} or db.hostname != "127.0.0.1":
        parser.error("use a disposable loopback-only PostgreSQL database")

    probe = opt.probe.read_bytes()
    a, a_config = publish_fixture(probe, "a")
    b, b_config = publish_fixture(probe, "b")
    if a == b or a_config == b_config:
        raise RuntimeError("fixtures must have distinct OCI manifests and configs")
    known = {a: a_config, b: b_config}
    with tempfile.TemporaryDirectory() as tmp:
        approval = core_approval(opt.binary.resolve(), opt.database_url, Path(tmp), a)
        kubectl("create", "namespace", NS)
        observed = {}
        for variant, desired, expected in (("a", a, "MATCH"), ("b", b, "MISMATCH"),
                                            ("held", a, "UNKNOWN")):
            report = create_and_observe("fixture-" + variant, REPO + "@" + desired, a, known,
                                        ready=variant != "held")
            observed[variant] = report
            if (report["result"] != expected
                    or (expected != "UNKNOWN" and report.get("observed_manifest") != desired)):
                raise RuntimeError(f"unexpected independent runtime observation {variant}: {report}")
        if len({r["pod_uid"] for r in observed.values()}) != len(observed):
            raise RuntimeError("observations did not identify distinct fresh Pods")
        print(json.dumps({"mode": "report_only", "synthetic_approval": approval,
                          "build_provenance": "not_attested", "local_oci_manifest_integrity": True,
                          "observations": observed}, sort_keys=True))


if __name__ == "__main__":
    main()
