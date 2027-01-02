"""Multi-host consumption of one approval, over the hybrid lifecycle (migrated from the retired generic-approval form in
test_pg_multihost_http.py; see hybrid_migration_dispositions.json, entries migrated_to).

Several Core processes share one legitimate deployment: one database, one trust manifest, one set of seeds. An approval recorded through
one host is authorized by exactly one authorization, whichever host is asked. Requires AIGOV_TEST_PG_ADMIN_URL and a release Core binary.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import pytest

from _hybrid_deployment import Deployment
from aigov_py.trusted import LifecycleRefused, ToolSpec
from aigov_py.trusted.integration import IntegrationConfig
from test_pg_multihost_http import ADMIN_URL, BIN, database  # noqa: F401  (the disposable database fixture)

pytestmark = pytest.mark.skipif(not (ADMIN_URL and BIN.exists()), reason="needs AIGOV_TEST_PG_ADMIN_URL and a release Core binary")

TENANT = "t1"
APPROVER = "approver-mh"


def _config() -> IntegrationConfig:
    return IntegrationConfig(
        tenant=TENANT,
        policy_id="policy-multihost",
        tools=(ToolSpec("model_promoted", "model:promote", "write", "model_version_id"),),
        approvers={APPROVER: "human-multihost"},
        agent_identity="agent:multihost",
        executor_identity="executor:multihost",
    )


def _promotion(run: str, tag: str) -> dict:
    return {
        "run_id": run,
        "artifact_path": f"registry://multihost/{tag}",
        "artifact_sha256": "22" * 32,
        "promotion_reason": "approved_by_human",
        "ai_system_id": "multihost-system",
        "dataset_id": "multihost-dataset",
        "model_version_id": f"mv-{tag}",
        "assessment_id": f"assessment-{tag}",
        "risk_id": f"risk-{tag}",
        "dataset_governance_commitment": "basic_compliance",
    }


@pytest.fixture()
def deployment(tmp_path, database):  # noqa: F811
    dep = Deployment(tmp_path, database, _config())
    try:
        yield dep
    finally:
        dep.close()


def test_an_approval_recorded_on_one_host_authorizes_once_across_hosts(deployment):
    # Consumption is at commit (contract 3.3): host B commits the authorized promotion, so the approval is consumed in the shared
    # database. Host C can no longer authorize it, whichever host recorded the approval.
    a = deployment.start_core("host-a")
    b = deployment.start_core("host-b")
    c = deployment.start_core("host-c")
    run = f"run-mh-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval_id = f"approval-{uuid.uuid4().hex}"
    approval = deployment.approve(a, approval_id, promo)
    performed: list[str] = []

    def perform(tool, args, execution_id):
        performed.append(args["model_version_id"])
        return {"success": True, "data": {"promoted": args["model_version_id"]}}

    via_b = deployment.integration(b, "b", perform, run)
    auth_b = via_b.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    assert auth_b["envelope"] and auth_b["payload"]["approval_id"] == approval["payload"]["approval_id"], auth_b
    outcome = via_b.execute("model_promoted", promo, authorization=auth_b, approval=approval)
    assert outcome.executed and performed == [promo["model_version_id"]], outcome

    via_c = deployment.integration(c, "c", perform, run)
    with pytest.raises(LifecycleRefused) as refused:
        via_c.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    assert str(refused.value).startswith("APPROVAL_ALREADY_CONSUMED"), str(refused.value)
    assert performed == [promo["model_version_id"]], "the second host performed nothing"

    import psycopg

    with psycopg.connect(deployment.database_url) as conn:
        consumed = conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]
        promoted = conn.execute(
            "select count(*) from ledger_events where tenant_id = %s and run_id = %s and event_type = 'model_promoted'", (TENANT, run)
        ).fetchone()[0]
    assert consumed == 1, consumed
    assert promoted == 1, promoted




def _recording(performed: list):
    """A performer that records each promotion it performs (the side effect of the promotion, in the test)."""

    def perform(tool, args, execution_id):
        performed.append(args["model_version_id"])
        return {"success": True, "data": {"promoted": args["model_version_id"]}}

    return perform


def _attempt(integ, promo, approval, perform_log: list) -> str:
    """One host's attempt: authorize, then commit. Returns 'executed', or the refusal reason."""
    try:
        auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    except LifecycleRefused as exc:
        return str(exc).split(":")[0].split(" ")[0]
    except OSError:
        return "unknown"
    try:
        outcome = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
    except LifecycleRefused as exc:
        return str(exc).split(":")[0].split(" ")[0]
    except OSError:
        return "unknown"
    if outcome.executed:
        perform_log.append(promo["model_version_id"])
        return "executed"
    return outcome.reason or "refused"


def _consumption_and_promotions(database_url: str, run: str) -> tuple[int, int]:
    import psycopg

    with psycopg.connect(database_url) as conn:
        consumed = conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]
        promoted = conn.execute(
            "select count(*) from ledger_events where tenant_id = %s and run_id = %s and event_type = 'model_promoted'", (TENANT, run)
        ).fetchone()[0]
    return consumed, promoted


def test_concurrent_consumption_across_hosts_authorizes_exactly_one(deployment):
    # Twelve attempts race across three hosts on one approval. Exactly one commit may consume it and record a promotion.
    import threading

    hosts = [deployment.start_core(n) for n in ("host-a", "host-b", "host-c")]
    run = f"run-race-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval = deployment.approve(hosts[0], f"approval-{uuid.uuid4().hex}", promo)
    performed: list[str] = []
    integrations = [deployment.integration(h, f"race-{i}", _recording(performed), run) for i, h in enumerate(hosts)]
    results: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(12)

    def attempt(i: int) -> None:
        barrier.wait()
        out = _attempt(integrations[i % 3], promo, approval, [])
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("executed") == 1, results
    assert len(performed) == 1, performed
    consumed, promoted = _consumption_and_promotions(deployment.database_url, run)
    assert consumed == 1 and promoted == 1, (consumed, promoted)


def test_a_host_killed_mid_consumption_cannot_leave_a_second_promotion(deployment):
    # A host is killed with calls in flight. At most one promotion is recorded, the database agrees with what clients were told,
    # and the approval is consumed at most once.
    import threading
    import time

    hosts = [deployment.start_core(n) for n in ("host-a", "host-b", "host-c")]
    run = f"run-kill-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval = deployment.approve(hosts[0], f"approval-{uuid.uuid4().hex}", promo)
    performed: list[str] = []
    integrations = [deployment.integration(h, f"kill-{i}", _recording(performed), run) for i, h in enumerate(hosts)]
    results: list[str] = []
    lock = threading.Lock()

    def attempt(i: int) -> None:
        out = _attempt(integrations[i % 3], promo, approval, [])
        with lock:
            results.append(out)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(18)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    hosts[1].kill()
    for t in threads:
        t.join()
    assert len(performed) <= 1, performed
    assert results.count("executed") == len(performed), (results, performed)
    consumed, promoted = _consumption_and_promotions(deployment.database_url, run)
    assert consumed <= 1 and promoted == len(performed), (consumed, promoted, performed)


def test_a_revoked_approval_stays_revoked_after_duplicate_acknowledgement(deployment):
    # Authorized on host A, then revoked before any commit (a consumed approval is not revocable, contract 3.4). A commit attempted on
    # host B is refused, and the approval reads as revoked and unconsumed from either host: a revocation is never undone by a retry.
    import psycopg

    a = deployment.start_core("host-a")
    b = deployment.start_core("host-b")
    run = f"run-rev-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval_id = f"approval-{uuid.uuid4().hex}"
    approval = deployment.approve(a, approval_id, promo)
    performed: list[str] = []
    via_a = deployment.integration(a, "rev-a", _recording(performed), run)
    auth = via_a.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)

    status, body = deployment.revoke(a, approval_id)
    assert status == 200 and body.get("revoked") is True, (status, body)

    via_b = deployment.integration(b, "rev-b", _recording(performed), run)
    refused = via_b.execute("model_promoted", promo, authorization=auth, approval=approval)
    assert not refused.executed, refused
    assert performed == [], "a revoked approval performed nothing"

    with psycopg.connect(deployment.database_url) as conn:
        consumed = conn.execute("select count(*) from approval_consumptions where tenant_id = %s", (TENANT,)).fetchone()[0]
        revocations = conn.execute("select count(*) from approval_revocations where tenant_id = %s", (TENANT,)).fetchone()[0]
    assert consumed == 0 and revocations == 1, (consumed, revocations)
    for host in (a, b):
        status, body = _get(host.url, f"/v1/approvals/{approval_id}", deployment)
        assert status == 200 and body.get("revoked") is True and body.get("consumed") is False, (status, body)


def _get(url: str, path: str, deployment: Deployment):
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url + path, headers={"Authorization": f"Bearer {deployment.state['keys'][next(iter(deployment.config.approvers))]}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_a_retry_of_an_authorized_call_returns_only_the_same_record_on_another_host(deployment):
    # The client lost the response after host A committed. The retry goes to host B with the same authorization: no second record,
    # no second consumption, and nothing performed again.
    import psycopg

    a = deployment.start_core("host-a")
    b = deployment.start_core("host-b")
    run = f"run-retry-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval = deployment.approve(a, f"approval-{uuid.uuid4().hex}", promo)
    performed: list[str] = []
    via_a = deployment.integration(a, "retry-a", _recording(performed), run)
    auth = via_a.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    assert via_a.execute("model_promoted", promo, authorization=auth, approval=approval).executed
    via_b = deployment.integration(b, "retry-b", _recording(performed), run)
    assert not via_b.execute("model_promoted", promo, authorization=auth, approval=approval).executed
    assert performed == [promo["model_version_id"]], performed
    consumed, promoted = _consumption_and_promotions(deployment.database_url, run)
    assert consumed == 1 and promoted == 1, (consumed, promoted)


def test_a_changed_payload_on_a_retry_on_another_host_is_refused_and_records_nothing(deployment):
    # A retry that changes the promotion (same approval, same authorization) on another host is refused: the authorization binds the
    # arguments. Nothing is performed and no second promotion is recorded.
    a = deployment.start_core("host-a")
    b = deployment.start_core("host-b")
    run = f"run-changed-{uuid.uuid4().hex[:8]}"
    promo = _promotion(run, uuid.uuid4().hex[:8])
    approval = deployment.approve(a, f"approval-{uuid.uuid4().hex}", promo)
    performed: list[str] = []
    via_a = deployment.integration(a, "changed-a", _recording(performed), run)
    auth = via_a.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
    changed = dict(promo, artifact_sha256="33" * 32)
    from aigov_py.trusted import hybrid as _h
    print("DBG auth binding", auth["payload"]["args_binding_hash"][:16], "promo", _h.operation_binding("model_promoted", promo)[:16], "changed", _h.operation_binding("model_promoted", changed)[:16], flush=True)
    via_b = deployment.integration(b, "changed-b", _recording(performed), run)
    try:
        outcome = via_b.execute("model_promoted", changed, authorization=auth, approval=approval)
        assert not outcome.executed, outcome
    except LifecycleRefused:
        pass
    assert performed == [], performed
    consumed, promoted = _consumption_and_promotions(deployment.database_url, run)
    assert consumed == 0 and promoted == 0, (consumed, promoted)
