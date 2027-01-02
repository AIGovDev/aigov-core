"""The shared hybrid replication fixture: one PostgreSQL primary and its standby (test_pg_failover_dpv.Cluster), one database on the
primary, and one legitimate deployment (_hybrid_deployment.Deployment) whose Cores connect to the primary. Every replication-group test
uses this fixture, so the durability, failover and failure-matrix properties are tested on the same hybrid lifecycle.

Durability modes are set per Core: ``sync`` (commits wait for a synchronous standby, the supported mode), ``single_node`` (the explicit
mode without a standby), or a deliberately unsupported value for fail-closed tests. Test-only; nothing here is used outside the suites.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from _hybrid_deployment import Deployment
from aigov_py.trusted import ApprovalChannel, LifecycleRefused, ToolSpec  # noqa: F401
from aigov_py.trusted.integration import IntegrationConfig
from test_pg_failover_dpv import Cluster

TENANT = "t1"
APPROVER = "approver-repl"


def replication_config() -> IntegrationConfig:
    return IntegrationConfig(
        tenant=TENANT,
        policy_id="policy-replication",
        tools=(ToolSpec("model_promoted", "model:promote", "write", "model_version_id"),),
        approvers={APPROVER: "human-replication"},
        agent_identity="agent:replication",
        executor_identity="executor:replication",
    )


def promotion(run: str, tag: str) -> dict[str, Any]:
    return {
        "run_id": run,
        "artifact_path": f"registry://replication/{tag}",
        "artifact_sha256": "44" * 32,
        "promotion_reason": "approved_by_human",
        "ai_system_id": "replication-system",
        "dataset_id": "replication-dataset",
        "model_version_id": f"mv-{tag}",
        "assessment_id": f"assessment-{tag}",
        "risk_id": f"risk-{tag}",
        "dataset_governance_commitment": "basic_compliance",
    }


class HybridReplication:
    """A replicated primary and standby, one database, one deployment. ``sync=False`` gives an asynchronous primary."""

    def __init__(self, root: Path, *, sync: bool = True, hints: bool = False) -> None:
        self.root = Path(root)
        self.cluster = Cluster(self.root / "pg", sync=sync, hints=hints)
        self.database = self.cluster.url(self.cluster.p_port, self.cluster.create_db(f"repl{uuid.uuid4().hex[:6]}"))
        self.standby_database = self.cluster.url(self.cluster.s_port, self.database.rsplit("/", 1)[1])
        self.deployment = Deployment(self.root, self.database, replication_config())

    def core(self, name: str, *, durability: str = "sync", extra_env: dict | None = None):
        env = {"AIGOV_DB_DURABILITY": durability, **(extra_env or {})}
        return self.deployment.start_core(name, extra_env=env)

    def close(self) -> None:
        self.deployment.close()
        self.cluster.stop()

    # ---- the hybrid lifecycle, the same calls the other suites use ----------------------------------------------------------

    def approve(self, core, tag: str):
        promo = promotion(f"run-{tag}-{uuid.uuid4().hex[:6]}", tag)
        approval = self.deployment.approve(core, f"approval-{tag}-{uuid.uuid4().hex[:8]}", promo)
        return promo, approval

    def authorize(self, core, promo, approval):
        integ = self.deployment.integration(core, f"auth-{uuid.uuid4().hex[:6]}", lambda *a, **k: {"success": True}, promo["run_id"])
        try:
            return 200, integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
        except LifecycleRefused as exc:
            return (503 if exc.code in ("DURABILITY_UNVERIFIED", "AUTHORITY_UNCONFIRMED") else 403), {"code": exc.code, "message": str(exc)}

    def commit(self, core, promo, approval, auth, performed: list):
        """Commit the authorization at ``core`` (consumes the approval). Returns the executor's outcome."""
        def perform(tool, args, execution_id):
            performed.append(args["model_version_id"])
            return {"success": True, "data": {"promoted": args["model_version_id"]}}

        integ = self.deployment.integration(core, f"commit-{uuid.uuid4().hex[:6]}", perform, promo["run_id"])
        return integ.execute("model_promoted", promo, authorization=auth, approval=approval)

    def counts(self, run: str, url: str | None = None) -> tuple[int, int]:
        """(approval consumptions, promotions recorded) for the tenant and run, read from the given database (default: the primary)."""
        import psycopg

        with psycopg.connect(url or self.database) as conn:
            consumed = conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]
            promoted = conn.execute(
                "select count(*) from ledger_events where tenant_id = %s and run_id = %s and event_type = 'model_promoted'", (TENANT, run)
            ).fetchone()[0]
        return consumed, promoted
