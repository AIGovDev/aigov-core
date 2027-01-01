"""The trusted execution lifecycle against a real AIGov Core process on PostgreSQL.

Each test drives the real flow: an approver signs an approval and submits it through the (test) gateway, the agent asks Core for an
authorization, and the executor verifies the bundle, commits the operation at Core, and performs it once. Core is the release-ready
``aigov_audit`` binary; the ledger is a fresh PostgreSQL database that this module creates and drops.

Skips, with the reason, when the environment does not provide a disposable PostgreSQL server (``AIGOV_E2E_PG_ADMIN_URL``, default
``postgres://postgres@127.0.0.1:55481/postgres``) or the Core binary (``AIGOV_CORE_BIN``). Nothing here touches another database.
"""

from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

import pytest

from _gateway import GatewayFixture
from aigov_py.trusted import ApprovalChannel, ApproverKey, LifecycleRefused, ToolSpec
from aigov_py.trusted.core import CoreClient
from aigov_py.trusted.integration import UNREACHABLE_URL, Integration, IntegrationConfig
from aigov_py.trusted.launch import start_binary, stop
from aigov_py.trusted.store_admin import migrate

PG_ADMIN = os.environ.get("AIGOV_E2E_PG_ADMIN_URL", "postgres://postgres@127.0.0.1:55481/postgres")
CORE_BIN = Path(os.environ.get("AIGOV_CORE_BIN", ""))
TENANT = "tenant-e2e"
AGENT = "agent:e2e"
EXECUTOR = "executor:e2e"
APPROVER = "approver-alice"
GATEWAY_ISSUER = "identity-gateway"


def _psql(sql: str) -> None:
    url = urlparse(PG_ADMIN)
    args = ["psql", "-h", url.hostname or "127.0.0.1", "-p", str(url.port or 5432), "-U", url.username or "postgres",
            "-Atqc", sql]
    subprocess.run(args, check=True, capture_output=True, timeout=60)


def _pg_available() -> bool:
    try:
        _psql("select 1")
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _promotion(tag: str) -> dict:
    return {
        # The approval is granted for one run (contract 3.2): the promotion names the run the integration authorizes.
        "run_id": f"run-{tag}",
        "artifact_path": f"registry://e2e/{tag}",
        "artifact_sha256": "11" * 32,
        "promotion_reason": "approved_by_human",
        "ai_system_id": "e2e-ai-system",
        "dataset_id": "e2e-dataset",
        "model_version_id": f"mv-{tag}",
        "assessment_id": f"assessment-{tag}",
        "risk_id": f"risk-{tag}",
        "dataset_governance_commitment": "basic_compliance",
    }


@pytest.fixture(scope="module")
def world():
    if not CORE_BIN.is_file():
        pytest.skip("AIGOV_CORE_BIN does not name a built aigov_audit binary")
    if not _pg_available():
        pytest.skip("no disposable PostgreSQL server reachable at AIGOV_E2E_PG_ADMIN_URL")
    db = "aigov_e2e_" + uuid.uuid4().hex[:12]
    _psql(f'create database "{db}"')
    url = urlparse(PG_ADMIN)
    db_url = f"postgres://{url.username or 'postgres'}@{url.hostname}:{url.port}/{db}"
    config = IntegrationConfig(
        tenant=TENANT,
        policy_id="policy-e2e",
        tools=(
            ToolSpec("model_promoted", "model:promote", "write", "model_version_id"),
            ToolSpec("read_model", "model:read", "read", "model_version_id"),
        ),
        approvers={APPROVER: "human-alice"},
        agent_identity=AGENT,
        executor_identity=EXECUTOR,
    )
    tmp = tempfile.TemporaryDirectory(prefix="aigov-e2e-")
    state_dir = Path(tmp.name) / "core"
    prefix = "e2e-" + uuid.uuid4().hex[:8]
    running = start_binary(state_dir, _free_port(), CORE_BIN, db_url, prefix=prefix, generate=config.generate)
    try:
        import json

        state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
        secrets = json.loads((state_dir / "secrets.json").read_text(encoding="utf-8"))
        gateway = GatewayFixture(secrets["gateway_ed25519_seed_hex"], issuer=GATEWAY_ISSUER, key_id="gw-1")
        yield {
            "config": config,
            "state": state,
            "secrets": secrets,
            "gateway": gateway,
            "url": running.core_url,
            "out": Path(tmp.name) / "exec",
        }
    finally:
        stop(state_dir, prefix=prefix)
        tmp.cleanup()
        try:
            _psql(f'drop database if exists "{db}"')
        except (OSError, subprocess.SubprocessError):
            pass


def _channel(w: dict, name: str = APPROVER, subject: str | None = None) -> ApprovalChannel:
    s = w["state"]
    k = w["secrets"]["approvers"][name]
    return ApprovalChannel(
        CoreClient(w["url"], s["keys"][name], actor=s["approver_identities"][name], system="e2e"),
        tenant=TENANT,
        principal=s["approver_principals"][name],
        subject=subject or s["approver_identities"][name],
        key=ApproverKey(bytes.fromhex(k["ed25519_seed_hex"]), bytes.fromhex(k["ml_dsa_65_seed_hex"]), k["signer_issuer_id"]),
        gateway=w["gateway"],
        trust_document=s["authorization_trust"],
    )


def _integration(w: dict, run_id: str | None = None) -> Integration:
    """One run's integration. The operator migrates the executor store before first use (the SDK never creates a schema)."""
    out = w["out"] / uuid.uuid4().hex
    out.mkdir(parents=True)
    migrate(out / "executor.sqlite", backup_dir=None)
    return Integration(w["config"], w["url"], w["state"], out, _performer(), run_id=run_id)


_PERFORMED: list = []


def _performer():
    def perform(tool, args, execution_id):
        _PERFORMED.append((tool, execution_id))
        return {"success": True, "data": {"promoted": args["model_version_id"]}}

    return perform


def test_an_approved_operation_is_authorized_executed_once_and_verifies(world):
    promo = _promotion("happy")
    before = len(_PERFORMED)
    approval = _channel(world).approve(approval_id=f"ha-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted")
    integ = _integration(world, run_id=promo["run_id"])
    auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    outcome = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
    assert outcome.executed, outcome.reason
    assert len(_PERFORMED) == before + 1
    checks = integ.verify([{"envelope": auth["envelope"], "payload": auth["payload"], "approval": approval}])
    assert all(c["ok"] for c in checks), checks


def test_the_same_authorization_cannot_run_twice(world):
    promo = _promotion("twice")
    approval = _channel(world).approve(approval_id=f"ha-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted")
    integ = _integration(world, run_id=promo["run_id"])
    auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    assert integ.execute("model_promoted", promo, authorization=auth, approval=approval).executed
    before = len(_PERFORMED)
    again = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
    assert not again.executed
    assert again.reason == "authorization_replayed"
    assert len(_PERFORMED) == before


def test_an_approval_authorizes_one_operation_only(world):
    """Core consumes an approval at the commit, not at authorization: two authorizations may be issued, one commit succeeds."""
    promo = _promotion("consumed")
    approval_id = f"ha-{uuid.uuid4().hex[:8]}"
    approval = _channel(world).approve(approval_id=approval_id, promotion_payload=promo, tool="model_promoted")
    first = _integration(world, run_id=promo["run_id"])
    second = _integration(world, run_id=promo["run_id"])
    auth_one = first.authorize(tool="model_promoted", approval_id=approval_id, promotion_payload=promo)
    auth_two = second.authorize(tool="model_promoted", approval_id=approval_id, promotion_payload=promo)
    assert first.execute("model_promoted", promo, authorization=auth_one, approval=approval).executed
    before = len(_PERFORMED)
    refused = second.execute("model_promoted", promo, authorization=auth_two, approval=approval)
    assert not refused.executed
    assert refused.reason == "approval_consumed"
    assert len(_PERFORMED) == before


def test_an_authorization_is_bound_to_the_approved_arguments(world):
    approved = _promotion("bound-approved")
    other = dict(approved, artifact_sha256="22" * 32)
    approval_id = f"ha-{uuid.uuid4().hex[:8]}"
    _channel(world).approve(approval_id=approval_id, promotion_payload=approved, tool="model_promoted")
    with pytest.raises(LifecycleRefused) as exc:
        _integration(world, run_id=approved["run_id"]).authorize(tool="model_promoted", approval_id=approval_id, promotion_payload=other)
    assert exc.value.code in ("BINDING_MISMATCH", "APPROVAL_INVALID"), exc.value.code


def test_a_human_the_gateway_cannot_map_to_an_approver_is_refused(world):
    promo = _promotion("stranger")
    with pytest.raises(LifecycleRefused) as exc:
        _channel(world, subject="human-mallory").approve(
            approval_id=f"ha-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted"
        )
    assert exc.value.code in ("HUMAN_NOT_REGISTERED", "PRINCIPAL_MISMATCH"), exc.value.code


def test_an_unreachable_core_performs_nothing(world):
    promo = _promotion("down")
    approval = _channel(world).approve(approval_id=f"ha-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted")
    integ = _integration(world, run_id=promo["run_id"])
    auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    before = len(_PERFORMED)
    down = integ.unreachable_view().execute("model_promoted", promo, authorization=auth, approval=approval)
    assert not down.executed
    assert down.reason == "core_unavailable"
    assert len(_PERFORMED) == before


def test_a_forged_authorization_is_refused_before_core_or_the_performer(world):
    promo = _promotion("forged")
    approval = _channel(world).approve(approval_id=f"ha-{uuid.uuid4().hex[:8]}", promotion_payload=promo, tool="model_promoted")
    integ = _integration(world, run_id=promo["run_id"])
    auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    forged = dict(auth, payload=dict(auth["payload"], tool_name="other_tool"))
    before = len(_PERFORMED)
    outcome = integ.execute("model_promoted", promo, authorization=forged, approval=approval)
    assert not outcome.executed
    assert len(_PERFORMED) == before
