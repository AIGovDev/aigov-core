"""Gate a real GitHub-attested artifact before a synthetic, runner-local commit."""

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from aigov_py.trusted import (
    Decision,
    Integration,
    IntegrationConfig,
    Tool,
    migrate,
    start_core,
    stop_core,
)

BASELINE = b"synthetic baseline\n"
TOOL = "promote_artifact"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_provenance(path, repo, workflow, source_ref, source_sha):
    # gh hashes this exact local file, fetches genuine GitHub attestations, then
    # verifies signatures/claims. A verifier failure aborts the whole demo.
    subprocess.run(
        [
            "gh", "attestation", "verify", str(path),
            "--repo", repo,
            "--signer-workflow", workflow,
            "--source-ref", source_ref,
            "--source-digest", source_sha,
            "--predicate-type", "https://slsa.dev/provenance/v1",
            "--deny-self-hosted-runners",
        ],
        check=True,
        timeout=120,
    )


def exercise(core, target, effects, a, b):
    if digest(a) == digest(b) or a == BASELINE or b == BASELINE:
        raise RuntimeError("fixtures must be distinct")
    args_a = {"target": "synthetic", "artifact_digest": digest(a)}
    args_b = {"target": "synthetic", "artifact_digest": digest(b)}
    call_id = "synthetic-promotion"

    request = core.request_approval(TOOL, args_a, call_id)
    if (
        request.decision is not Decision.ALLOW
        or not request.event_id
        or not request.record_hash
        or not request.policy_revision
        or request.authorization is not None
    ):
        raise RuntimeError(f"unrecorded/non-request response: {request.reason}")
    approval = core.approve("lead", request, TOOL, args_a, call_id)
    if approval.decision is not Decision.ALLOW or not approval.event_id:
        raise RuntimeError(f"approval did not persist: {approval.reason}")

    before = target.read_bytes()
    if before != BASELINE or effects:
        raise RuntimeError("synthetic target not at fresh baseline")

    wrong = core.call(TOOL, args_b, call_id, approval.event_id)
    if (
        wrong.decision is not Decision.DENY
        or wrong.reason != "approval_linkage_mismatch"
        or wrong.authorization is not None
    ):
        raise RuntimeError(f"unexpected B verdict: {wrong.decision}: {wrong.reason}")
    if target.read_bytes() != before or effects:
        raise RuntimeError("denied artifact changed target")

    right = core.call(TOOL, args_a, call_id, approval.event_id)
    if right.decision is not Decision.ALLOW or not right.authorization:
        raise RuntimeError(f"unexpected A verdict: {right.decision}: {right.reason}")
    result = core.execute(TOOL, args_a, right)
    if not result.executed or not result.receipt_recorded:
        raise RuntimeError(f"synthetic execution or receipt missing: {result.reason}")
    after = target.read_bytes()
    if after != a or effects != [digest(a)]:
        raise RuntimeError("observed target was not updated exactly once with A")

    checks = core.verify([right.authorization])
    if not checks or not all(check["ok"] for check in checks):
        raise RuntimeError(f"audit evidence verification failed: {checks}")
    return {
        "artifact_a": {"digest": digest(a), "verdict": "ALLOW", "effects": 1},
        "artifact_b": {"digest": digest(b), "verdict": "DENY", "effects": 0,
                       "reason": wrong.reason},
        "target_before": digest(before),
        "target_after": digest(after),
        "receipt_recorded": result.receipt_recorded,
        "audit_verified": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--artifact-a", required=True, type=Path)
    parser.add_argument("--artifact-b", required=True, type=Path)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--source-ref", required=True)
    parser.add_argument("--source-sha", required=True)
    opt = parser.parse_args()
    db = urlparse(opt.database_url)
    if db.scheme not in {"postgres", "postgresql"} or db.hostname != "127.0.0.1":
        parser.error("use a fresh loopback-only PostgreSQL database")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Snapshot bytes once. Verification and the synthetic effect both use
        # those exact bytes; the external artifact paths are not read again.
        a = opt.artifact_a.read_bytes()
        b = opt.artifact_b.read_bytes()
        for filename, data in (("a.bin", a), ("b.bin", b)):
            snapshot = root / filename
            snapshot.write_bytes(data)
            verify_provenance(
                snapshot, opt.repo, opt.workflow, opt.source_ref, opt.source_sha
            )
            if snapshot.read_bytes() != data:
                raise RuntimeError("verified snapshot changed during verification")

        effects = []
        target = root / "synthetic-target.bin"
        target.write_bytes(BASELINE)

        candidates = {digest(a): a, digest(b): b}

        def perform(tool, args, execution_id):
            expected_digest = args.get("artifact_digest")
            if (
                tool != TOOL
                or args.get("target") != "synthetic"
                or expected_digest not in candidates
            ):
                raise RuntimeError("executor arguments do not bind captured bytes")
            candidate = root / "synthetic-target.next"
            candidate.write_bytes(candidates[expected_digest])
            if digest(candidate.read_bytes()) != args["artifact_digest"]:
                raise RuntimeError("candidate bytes changed before commit")
            os.replace(candidate, target)
            effects.append(args["artifact_digest"])
            return {"success": True, "data": {"synthetic": True,
                    "artifact_digest": args["artifact_digest"]}}

        config = IntegrationConfig(
            tenant="github-provenance-demo", policy_id="github-provenance-demo",
            tools=(Tool(TOOL, "artifact:promote", "write", resource_key="target"),),
            approvers={"lead": "lead@example.test"},
            agent_identity="agent:github-provenance",
            executor_identity="executor:github-provenance",
        )
        state_dir = root / "core"
        running, prefix = start_core(
            config, state_dir, port=18590, mode="binary",
            binary=opt.binary.resolve(), database_url=opt.database_url,
        )
        try:
            state = json.loads(running.state_file.read_text())
            work = root / "executor"
            work.mkdir()
            migrate(work / "executor.sqlite", backup_dir=None)
            core = Integration(config, running.core_url, state, work, perform)
            report = exercise(core, target, effects, a, b)
            report["github_provenance_verified"] = True
            print(json.dumps(report, sort_keys=True))
        finally:
            stop_core(state_dir, prefix)


if __name__ == "__main__":
    main()
