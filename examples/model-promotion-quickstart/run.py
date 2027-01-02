#!/usr/bin/env python3
"""Canonical quickstart: the supported model_promoted authorization lifecycle against a real AIGov Core on PostgreSQL.

The flow, in order: a human approver signs an approval through the gateway; the agent asks Core for a hybrid authorization for the
approved promotion; the executor verifies Core's signed authorization and performs the promotion once; then a replay of the same
authorization is refused, and so is a second authorization on the consumed approval. Nothing is performed unless Core authorizes it.

Requirements (nothing here is paid, and no model or cloud account is used):
- AIGOV_CORE_BIN: a built ``aigov_audit`` release binary (see quickstart.sh, which builds it from this repository).
- AIGOV_QS_PG_ADMIN_URL: a local, disposable PostgreSQL server, for example ``postgres://aigov@127.0.0.1:5432/postgres``. This script
  creates one database for the run and drops it afterwards. It refuses any host that is not local.

Exit status: 0 when every check passes; 1 when a check fails; 2 when the environment is not set up.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from gateway_stand_in import GatewayFixture  # noqa: E402  (demonstration gateway; see its header)

from aigov_py.trusted import ApprovalChannel, ApproverKey, LifecycleRefused, ToolSpec  # noqa: E402
from aigov_py.trusted.core import CoreClient  # noqa: E402
from aigov_py.trusted.integration import Integration, IntegrationConfig  # noqa: E402
from aigov_py.trusted.launch import start_binary, stop  # noqa: E402
from aigov_py.trusted.store_admin import migrate  # noqa: E402

RUN_ID = "run-quickstart"
TENANT = "tenant-quickstart"
AGENT = "agent:quickstart"
EXECUTOR = "executor:quickstart"
APPROVER = "approver-quickstart"
GATEWAY_ISSUER = "identity-gateway"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _fail_setup(message: str) -> None:
    print(f"setup: {message}", file=sys.stderr)
    raise SystemExit(2)


def _psql(admin: str, sql: str) -> None:
    url = urlparse(admin)
    args = ["psql", "-h", url.hostname or "127.0.0.1", "-p", str(url.port or 5432), "-U", url.username or "postgres",
            "-d", "postgres", "-Atqc", sql]
    subprocess.run(args, check=True, capture_output=True, timeout=60)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _promotion(tag: str) -> dict:
    return {
        # The approval is granted for one run: the promotion names the run the integration authorizes (contract 3.2).
        "run_id": RUN_ID,
        "artifact_path": f"registry://quickstart/{tag}",
        "artifact_sha256": "11" * 32,
        "promotion_reason": "approved_by_human",
        "ai_system_id": "quickstart-ai-system",
        "dataset_id": "quickstart-dataset",
        "model_version_id": f"mv-{tag}",
        "assessment_id": f"assessment-{tag}",
        "risk_id": f"risk-{tag}",
        "dataset_governance_commitment": "basic_compliance",
    }


def main() -> int:
    core_bin = Path(os.environ.get("AIGOV_CORE_BIN", ""))
    admin = os.environ.get("AIGOV_QS_PG_ADMIN_URL", "")
    if not core_bin.is_file():
        _fail_setup("set AIGOV_CORE_BIN to a built aigov_audit binary (see quickstart.sh)")
    if not admin:
        _fail_setup("set AIGOV_QS_PG_ADMIN_URL to a local disposable PostgreSQL server")
    if (urlparse(admin).hostname or "") not in LOCAL_HOSTS:
        _fail_setup("AIGOV_QS_PG_ADMIN_URL must name a local server")
    try:
        _psql(admin, "select 1")
    except (OSError, subprocess.SubprocessError) as exc:
        _fail_setup(f"PostgreSQL is not reachable at AIGOV_QS_PG_ADMIN_URL: {exc}")

    db = "aigov_qs_" + uuid.uuid4().hex[:12]
    _psql(admin, f'create database "{db}"')
    url = urlparse(admin)
    db_url = f"postgres://{url.username or 'postgres'}@{url.hostname}:{url.port}/{db}"
    config = IntegrationConfig(
        tenant=TENANT,
        policy_id="policy-quickstart",
        tools=(
            ToolSpec("model_promoted", "model:promote", "write", "model_version_id"),
            ToolSpec("read_model", "model:read", "read", "model_version_id"),
        ),
        approvers={APPROVER: "human-quickstart"},
        agent_identity=AGENT,
        executor_identity=EXECUTOR,
    )
    checks: list[tuple[str, bool, str]] = []
    performed: list[str] = []

    def perform(tool, args, execution_id):
        # The promotion itself. A real deployment promotes the model in its registry here; the quickstart records it.
        performed.append(args["model_version_id"])
        return {"success": True, "data": {"promoted": args["model_version_id"]}}

    with tempfile.TemporaryDirectory(prefix="aigov-quickstart-") as tmp:
        state_dir = Path(tmp) / "core"
        prefix = "qs-" + uuid.uuid4().hex[:8]
        running = start_binary(state_dir, _free_port(), core_bin, db_url, prefix=prefix, generate=config.generate)
        try:
            state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
            secrets = json.loads((state_dir / "secrets.json").read_text(encoding="utf-8"))
            gateway = GatewayFixture(secrets["gateway_ed25519_seed_hex"], issuer=GATEWAY_ISSUER, key_id="gw-1")
            approver = secrets["approvers"][APPROVER]
            channel = ApprovalChannel(
                CoreClient(running.core_url, state["keys"][APPROVER], actor=state["approver_identities"][APPROVER], system="quickstart"),
                tenant=TENANT,
                principal=state["approver_principals"][APPROVER],
                subject=state["approver_identities"][APPROVER],
                key=ApproverKey(bytes.fromhex(approver["ed25519_seed_hex"]), bytes.fromhex(approver["ml_dsa_65_seed_hex"]),
                                approver["signer_issuer_id"]),
                gateway=gateway,
                trust_document=state["authorization_trust"],
            )
            promo = _promotion("quickstart")
            approval = channel.approve(approval_id=f"qs-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted")

            out = Path(tmp) / "executor"
            out.mkdir()
            migrate(out / "executor.sqlite", backup_dir=None)
            integ = Integration(config, running.core_url, state, out, perform, run_id=RUN_ID)

            auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
            outcome = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
            checks.append(("authorized and performed once", outcome.executed and performed == [promo["model_version_id"]], outcome.reason or ""))

            verdicts = integ.verify([{"envelope": auth["envelope"], "payload": auth["payload"], "approval": approval}])
            checks.append(("executor verifies Core's signed authorization", all(v["ok"] for v in verdicts), json.dumps(verdicts)[:200]))

            replay = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
            checks.append(("a replay of the same authorization is refused", not replay.executed and len(performed) == 1, replay.reason or ""))

            # Once consumed, the approval authorizes nothing more: Core refuses a new authorization with a stable code.
            try:
                integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
                consumed_ok, detail = False, "a second authorization was issued for a consumed approval"
            except LifecycleRefused as exc:
                consumed_ok, detail = str(exc).startswith("APPROVAL_ALREADY_CONSUMED"), str(exc)[:160]
            checks.append(("the consumed approval authorizes nothing more (APPROVAL_ALREADY_CONSUMED)",
                           consumed_ok and len(performed) == 1, detail))
        finally:
            stop(state_dir, prefix=prefix)
            try:
                _psql(admin, f'drop database if exists "{db}"')
            except (OSError, subprocess.SubprocessError) as exc:
                print(f"cleanup: could not drop {db}: {exc}", file=sys.stderr)

    failed = [name for name, ok, _ in checks if not ok]
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if not ok else ""))
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed; performed={performed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
