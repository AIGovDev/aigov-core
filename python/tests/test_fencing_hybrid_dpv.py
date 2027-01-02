"""Core and executor fencing over the hybrid authorization contract (migrated from test_fencing_core_dpv.py; see the disposition
entries with ``migrated_to``). The properties are those of the original suite: the epoch is in the signed payload (I5), the executor
accepts only the current epoch (I6), a former holder cannot issue after a transfer (I3), quorum loss stops issuance (I3, I4), a
coordinator member's failure keeps authority (I4), and two Cores cannot both start as the authority.

Nothing is mocked: a real three-member etcd quorum, real Core processes on one PostgreSQL database with one legitimate deployment, and
the SDK executor reads the quorum itself. Requires FENCING_DIR (set by the suite's own etcd isolation), etcd, and AIGOV_TEST_PG_ADMIN_URL.
"""

from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path

import pytest

from _hybrid_deployment import Deployment
from aigov_py.trusted import LifecycleRefused, ToolSpec
from aigov_py.trusted.executor import Executor
from aigov_py.trusted.integration import IntegrationConfig
from test_fencing_core_dpv import ENDPOINTS, _cluster, _fencing_env, _members_alive, _revoke_leader, _wait_quorum, quorum  # noqa: F401
from test_pg_multihost_hybrid import _promotion
from test_pg_multihost_http import ADMIN_URL, database  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "aigov_py"))
import fencing_authority as fa  # noqa: E402

from aigov_py import authorization_hybrid as ah  # noqa: E402
from aigov_py.crypto_trust import load_trust  # noqa: E402

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs AIGOV_TEST_PG_ADMIN_URL")

TENANT = "t1"
APPROVER = "approver-fence"


def _config() -> IntegrationConfig:
    return IntegrationConfig(
        tenant=TENANT,
        policy_id="policy-fencing",
        tools=(ToolSpec("model_promoted", "model:promote", "write", "model_version_id"),),
        approvers={APPROVER: "human-fencing"},
        agent_identity="agent:fencing",
        executor_identity="executor:fencing",
    )


@pytest.fixture()
def deployment(tmp_path, database, quorum):  # noqa: F811
    dep = Deployment(tmp_path, database, _config())
    try:
        yield dep
    finally:
        dep.close()


def _start(dep: Deployment, name: str, cluster: str, node: str):
    """A Core of the shared deployment, fenced by the cluster. The operator's one-time step (the fence record) is idempotent."""
    fa.Authority(ENDPOINTS, cluster=cluster).initialize()
    return dep.start_core(name, extra_env=_fencing_env(cluster, node))


def _approve(dep: Deployment, core, tag: str):
    """A recorded approval for one promotion. Approvals are recorded before any fencing change in these tests."""
    promo = _promotion(f"run-{tag}", tag)
    approval = dep.approve(core, f"approval-{tag}-{uuid.uuid4().hex[:6]}", promo)
    return promo, approval


def _authorize(dep: Deployment, core, promo, approval) -> tuple[int, dict]:
    """POST /v1/authorizations through the SDK: (200, the hybrid authorization) or (status, Core's refusal code)."""
    integ = dep.integration(core, f"auth-{uuid.uuid4().hex[:6]}", lambda *a, **k: {"success": True}, promo["run_id"])
    try:
        auth = integ.authorize(tool="model_promoted", approval_id=approval["payload"]["approval_id"], promotion_payload=promo)
        return 200, {"authorization": auth}
    except LifecycleRefused as exc:
        status = 503 if exc.code == "AUTHORITY_UNCONFIRMED" else 403
        return status, {"code": exc.code, "message": str(exc)}


def _accepts(authority: fa.Authority, payload: dict) -> bool:
    """The SDK executor's own rule (I6), with the quorum read by the executor itself."""
    executor = Executor(core=None, trust=object(), tenant=TENANT, audience="executor:fencing", store=None, tools={},
                        performer=lambda *a, **k: None, fencing=authority)
    try:
        executor._check_epoch(payload)
        return True
    except Exception:  # noqa: BLE001 - a refusal of any kind is "not accepted"
        return False


def _signed_history_ok(dep: Deployment, auth: dict) -> bool:
    """The signature verifies under the deployment's trust, ignoring freshness and fencing: the history of an authorization."""
    trust = load_trust(dict(dep.state["authorization_trust"]))
    issued = ah.times_from_payload(auth["payload"]) if hasattr(ah, "times_from_payload") else None  # noqa: F841
    when = __import__("datetime").datetime.fromisoformat(auth["payload"]["issued_at_utc"].replace("Z", "+00:00"))
    try:
        ah._verify_checked(auth["envelope"], auth["payload"], ah.AUTH_PURPOSE, ah.AUTH_SCHEMA, trust, ah.Times(now=when, key_time=when))
        return True
    except ah.AuthRefused:
        return False


def test_issued_authorization_carries_the_current_epoch_and_the_executor_accepts_it(deployment, quorum):  # noqa: F811
    core = _start(deployment, "core-a", quorum, "core-a")
    promo, approval = _approve(deployment, core, "issue")
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 200, (status, body)
    auth = body["authorization"]
    epoch = fa.Authority(ENDPOINTS, cluster=quorum).current()[0]
    assert auth["payload"]["fencing_epoch"] == epoch, (auth["payload"], epoch)
    assert _accepts(fa.Authority(ENDPOINTS, cluster=quorum), auth["payload"])


def test_authority_transfer_makes_the_old_epoch_stale_and_replays_are_refused(deployment, quorum):  # noqa: F811
    old = _start(deployment, "core-old", quorum, "core-old")
    promo, approval = _approve(deployment, old, "transfer")
    status, body = _authorize(deployment, old, promo, approval)
    assert status == 200, (status, body)
    before = body["authorization"]
    assert _accepts(fa.Authority(ENDPOINTS, cluster=quorum), before["payload"])
    old.kill()
    _revoke_leader(quorum)
    new = _start(deployment, "core-new", quorum, "core-new")
    status, body = _authorize(deployment, new, promo, approval)
    assert status == 200, (status, body)
    after = body["authorization"]
    assert after["payload"]["fencing_epoch"] > before["payload"]["fencing_epoch"]
    assert _accepts(fa.Authority(ENDPOINTS, cluster=quorum), after["payload"])
    # The authorization minted before the transfer is stale now, however often it is presented.
    for _ in range(3):
        assert not _accepts(fa.Authority(ENDPOINTS, cluster=quorum), before["payload"])
    # Its signature is still valid as history: the signer is identified, the epoch is not current.
    assert _signed_history_ok(deployment, before)


def test_a_former_holder_cannot_issue_after_the_transfer(deployment, quorum):  # noqa: F811
    holder = _start(deployment, "core-h", quorum, "core-h")
    promo, approval = _approve(deployment, holder, "holder")
    _revoke_leader(quorum)
    successor = _start(deployment, "core-s", quorum, "core-s")
    # The holder's local lease is still in memory, but the quorum says another node holds the epoch. It must refuse.
    status, body = _authorize(deployment, holder, promo, approval)
    assert status == 503 and "authorization" not in body and body["code"] == "AUTHORITY_UNCONFIRMED", (status, body)
    status, body = _authorize(deployment, successor, promo, approval)
    assert status == 200 and body["authorization"], (status, body)


def test_quorum_loss_stops_issuance_and_recovery_needs_a_new_authority(deployment, quorum):  # noqa: F811
    core = _start(deployment, "core-q", quorum, "core-q")
    promo, approval = _approve(deployment, core, "quorum")
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 200 and body["authorization"], (status, body)
    _cluster("kill", "m1")
    _cluster("kill", "m2")
    assert _members_alive() == 1, "the test must run with exactly one member left"
    time.sleep(5)  # longer than the TTL: no keepalive can succeed, so the lease expires locally
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 503 and "authorization" not in body, (status, body)
    _cluster("restart", "m1")
    _cluster("restart", "m2")
    _wait_quorum()
    # The quorum is back. The Core may resume only if the quorum still confirms its own epoch: any authorization issued now carries the
    # epoch the quorum holds at that moment, held by this Core. Nothing else is acceptable.
    status, body = _authorize(deployment, core, promo, approval)
    if status == 200:
        current = fa.Authority(ENDPOINTS, cluster=quorum).current()
        assert current is not None and current[1] == "core-q", current
        assert body["authorization"]["payload"]["fencing_epoch"] == current[0]
    else:
        assert status == 503 and "authorization" not in body, (status, body)
    core.kill()
    # The previous holder's lease expires on its own. An expired lease is not a fence: a takeover is refused until the former holder is
    # stopped and its fence is recorded by the operator's fencing step.
    deadline = time.time() + 30
    while fa.Authority(ENDPOINTS, cluster=quorum).current() is not None:
        assert time.time() < deadline, "the previous holder's lease did not expire"
        time.sleep(0.5)
    with pytest.raises(fa.FenceRequired):
        fa.Authority(ENDPOINTS, cluster=quorum).acquire("core-q2")
    fa.Authority(ENDPOINTS, cluster=quorum).record_node_fenced("core-q")
    fa.Authority(ENDPOINTS, cluster=quorum).fence_current()
    recovered = _start(deployment, "core-q2", quorum, "core-q2")
    status, body = _authorize(deployment, recovered, promo, approval)
    assert status == 200 and body["authorization"], (status, body)


def test_one_coordinator_member_down_keeps_authority_and_epoch(deployment, quorum):  # noqa: F811
    core = _start(deployment, "core-m", quorum, "core-m")
    promo, approval = _approve(deployment, core, "member")
    epoch = fa.Authority(ENDPOINTS, cluster=quorum).current()[0]
    _cluster("kill", "m1")
    assert _members_alive() == 2
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 200 and body["authorization"], (status, body)
    assert body["authorization"]["payload"]["fencing_epoch"] == epoch
    _cluster("restart", "m1")
    _wait_quorum()


def test_two_cores_cannot_both_start_as_the_authority(deployment, quorum):  # noqa: F811
    first = _start(deployment, "core-f", quorum, "core-f")
    assert first is not None
    with pytest.raises(RuntimeError):
        _start(deployment, "core-g", quorum, "core-g")


def test_a_stale_authorization_is_refused_by_the_executor_and_by_core_at_commit(deployment, quorum):  # noqa: F811
    """Replaces the legacy status-endpoint check. The hybrid contract has no status route for authorizations; what matters is that an
    executor that presents a stale authorization is refused by the executor's own quorum read, and by Core's commit, and performs
    nothing. Adversarial review finding (status alone must not be the only check) is preserved: the executor checks on its own."""
    old = _start(deployment, "st-old", quorum, "st-old")
    promo, approval = _approve(deployment, old, "stale")
    status, body = _authorize(deployment, old, promo, approval)
    assert status == 200, (status, body)
    before = body["authorization"]
    old.kill()
    _revoke_leader(quorum)
    new = _start(deployment, "st-new", quorum, "st-new")
    performed: list = []
    fenced = deployment.integration(new, "stale-executor", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
    fenced.executor._fencing = fa.Authority(ENDPOINTS, cluster=quorum)
    outcome = fenced.execute("model_promoted", promo, authorization=before, approval=approval)
    assert not outcome.executed and outcome.reason == "fencing_epoch_stale", outcome
    assert performed == []
    unfenced = deployment.integration(new, "stale-unfenced", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
    outcome = unfenced.execute("model_promoted", promo, authorization=before, approval=approval)
    assert not outcome.executed, outcome
    assert performed == [], "Core's commit refuses a stale authorization too"


def test_a_fenced_core_with_no_authority_issues_nothing(deployment, quorum):  # noqa: F811
    """The mutation sweep found issuance allowed when the quorum holds no authority. The Core must refuse: nothing is stamped or signed."""
    core = _start(deployment, "core-none", quorum, "core-none")
    promo, approval = _approve(deployment, core, "noauth")
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 200 and body["authorization"], (status, body)
    _revoke_leader(quorum)  # the quorum now holds no authority at all
    assert fa.Authority(ENDPOINTS, cluster=quorum).current() is None
    status, body = _authorize(deployment, core, promo, approval)
    assert status == 503 and "authorization" not in body and body["code"] == "AUTHORITY_UNCONFIRMED", (status, body)


def test_a_fenced_core_with_no_authority_refuses_an_unstamped_authorization_at_commit(deployment, quorum):  # noqa: F811
    """An authorization issued before fencing was configured carries no epoch. A fenced Core that finds no authority must refuse to
    commit it: the absence of an epoch is not a reason to accept (the mutation sweep found this check was not asserted)."""
    unfenced = deployment.start_core("core-unfenced")  # the same deployment, without fencing: it issues an unstamped authorization
    promo, approval = _approve(deployment, unfenced, "unstamped")
    status, body = _authorize(deployment, unfenced, promo, approval)
    assert status == 200 and body["authorization"], (status, body)
    auth = body["authorization"]
    assert "fencing_epoch" not in auth["payload"], auth["payload"]
    fenced = _start(deployment, "core-fenced-commit", quorum, "core-fenced-commit")
    _revoke_leader(quorum)
    assert fa.Authority(ENDPOINTS, cluster=quorum).current() is None
    performed: list = []
    integ = deployment.integration(fenced, "unstamped-exec", lambda t, a, e: performed.append(a) or {"success": True}, promo["run_id"])
    outcome = integ.execute("model_promoted", promo, authorization=auth, approval=approval)
    assert not outcome.executed and performed == [], outcome
