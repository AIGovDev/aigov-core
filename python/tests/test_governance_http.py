"""Signed-governance scenarios over HTTP: policy bundles and a signed key registry, across independent Core instances.

Every scenario starts real Core processes (staging environment, database ledger, registry-mode signing, a signed policy bundle),
sends real HTTP requests, and checks the results against the signed inputs. Hosts share only the PostgreSQL database.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import uuid
from pathlib import Path

import pytest
from nacl.signing import VerifyKey

from governance_fixture import APPROVER, PolicyIssuer, Registry
from test_pg_multihost_http import ADMIN_URL, RUN, TENANT, Core, _authorization, _chain_from_database, database  # noqa: F401
from test_crash_consistency_core import free_port  # noqa: F401

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="needs AIGOV_TEST_PG_ADMIN_URL")

STAGING = {"AIGOV_ENVIRONMENT": "staging"}


def _approval_event(approval: str, call: str) -> dict:
    return {
        "event_id": approval,
        "event_type": "human_approved",
        "ts_utc": "2026-11-29T10:00:00Z",
        "actor": "human",
        "system": "governance",
        "run_id": RUN,
        "payload": {"approver": APPROVER, "decision": "approve", "scope": "tool_execution", "tool_call_id": call},
    }


def _call_event(event_id: str, call: str, approval: str) -> dict:
    return {
        "event_id": event_id,
        "event_type": "consequential_tool_call",
        "ts_utc": "2026-11-29T10:01:00Z",
        "actor": "agent",
        "system": "governance",
        "run_id": RUN,
        "payload": {"tool_name": "create_file", "tool_call_id": call, "approval_event_id": approval,
                    "args_binding_hash": "b" * 64},
    }


class Governance:
    """A registry, a policy issuer, and the migrated database, for one scenario."""

    def __init__(self, tmp: Path, db_url: str) -> None:
        self.tmp = tmp
        self.db_url = db_url
        # The schema first: the registry anchor table is created by the migrations.
        Core(tmp, "schema-host", db_url=db_url, migrate=True).close()
        self.issuer = PolicyIssuer()
        self.bundle_v1 = self.issuer.bundle(tmp / "policy-v1.json", "1")
        self.registry = Registry(tmp / "registry", db_url, f"gov-{uuid.uuid4().hex[:8]}")
        self.registry.register_active("exe-1")
        self.hosts: list[Core] = []

    def host(self, name: str, *, bundle: Path | None = None, kids: list[str] | None = None) -> Core:
        bundle = bundle or self.bundle_v1
        host_dir = self.tmp / f"host-{name}"
        env = {
            **STAGING,
            "AIGOV_POLICY_BUNDLE_FILE": str(bundle),
            "AIGOV_POLICY_TRUST_ED25519_JSON": self.issuer.trust_env(),
            **self.registry.publish(host_dir / "registry", kids or ["exe-1"]),
        }
        core = Core(self.tmp, f"gov-{name}", db_url=self.db_url, extra_env=env)
        self.hosts.append(core)
        return core

    def close(self) -> None:
        for h in self.hosts:
            h.close()


AUTHORIZATION_DOMAIN = b"aigov.execution_authorization.v1\x00"


def _verify_authorization(auth: dict, public_key_b64: str) -> None:
    """The authorization's signature, checked with the registry key's public key, with the signed message the Core signs."""
    from base64 import b64decode

    from aigov_py.canonical_json import canonical_bytes

    message = AUTHORIZATION_DOMAIN + canonical_bytes(auth["payload"])
    VerifyKey(b64decode(public_key_b64)).verify(message, b64decode(auth["signature"]))


def test_a_staging_host_issues_an_authorization_signed_by_the_registry_key(tmp_path, database):  # noqa: F811
    g = Governance(tmp_path, database)
    host = g.host("a")
    try:
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:8]}"
        status, body = host.post(_approval_event(approval, call), key="pg-approver-key")
        assert status == 200, (status, body)

        status, body = host.post(_call_event(f"call-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body), (status, body)
        claims = _authorization(body)["payload"]
        assert claims["signing_key_id"] == "exe-1", claims
        _verify_authorization(_authorization(body), g.registry.world.keys["exe-1"][1])
        _chain_from_database(database, TENANT)
    finally:
        g.close()


# ---- Shared helpers for the scenarios ------------------------------------------------------------------------------------------


def _issued(db_url: str) -> list[dict]:
    """Every issued authorization in the database, with its signed payload, issue time, and expiry."""
    import psycopg

    out = []
    with psycopg.connect(db_url) as conn:
        for event_id, authorization_json, issued_at in conn.execute(
            "select event_id, authorization_json, issued_at from issued_authorizations where tenant_id = %s order by issued_at", (TENANT,)
        ).fetchall():
            signed = json.loads(authorization_json)
            out.append({"event_id": event_id, "issued_at": issued_at, "payload": signed["payload"], "signature": signed["signature"]})
    return out


def _db_now(db_url: str):
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select clock_timestamp()").fetchone()[0]


def _consumed(db_url: str) -> list[str]:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return [r[0] for r in conn.execute("select approval_event_id from approval_consumptions where tenant_id = %s", (TENANT,)).fetchall()]


def _wait_for_issuance(db_url: str, count: int, timeout: float = 60) -> None:
    """Block until `count` authorizations exist, so a transition happens while issuance is under way."""
    deadline = time.time() + timeout
    while len(_issued(db_url)) < count:
        if time.time() > deadline:
            raise AssertionError(f"fewer than {count} authorizations were issued before the transition")
        time.sleep(0.05)


def _approve(host: Core, approval: str, call: str) -> None:
    status, body = host.post(_approval_event(approval, call), key="pg-approver-key")
    assert status == 200, (status, body)


def _run_flood(hosts: list[Core], calls: list[tuple[str, str]], *, during=None, clients: int = 6):
    """Send one consequential call per (call, approval) pair, round-robin across hosts, from several threads. `during` runs once
    the flood has started, and its return value is passed back. Returns every (host index, status, body)."""
    results: list[tuple[int, int, dict]] = []
    lock = threading.Lock()
    started = threading.Event()
    queue = list(enumerate(calls))
    qlock = threading.Lock()

    def worker() -> None:
        while True:
            with qlock:
                if not queue:
                    return
                i, (call, approval) = queue.pop(0)
            started.set()
            idx = i % len(hosts)
            try:
                status, body = hosts[idx].post(_call_event(f"call-{uuid.uuid4().hex}", call, approval))
            except OSError as exc:
                status, body = 0, {"error": type(exc).__name__}
            with lock:
                results.append((idx, status, body))

    threads = [threading.Thread(target=worker) for _ in range(clients)]
    for t in threads:
        t.start()
    extra = None
    if during:
        started.wait(timeout=30)
        extra = during()
    for t in threads:
        t.join()
    return results, extra


def _authorized(results) -> list[tuple[int, int, dict]]:
    return [r for r in results if r[1] == 200 and _authorization(r[2])]


# ---- Key rotation during authorization issuance -----------------------------------------------------------------------------------


def test_key_rotation_during_issuance_is_linearized_across_independent_hosts(tmp_path, database):  # noqa: F811
    """Three staging hosts issue authorizations while the signing key is rotated. Two hosts receive the new registry; one stays
    stale. Invariants checked afterwards, from the database and from the signed payloads:

    - no authorization signed by the old key was issued after the rotation was acknowledged (the rotation's anchor commit happened
      before that, and the stale copy is refused by the anchor check);
    - the stale host refuses issuance (no authorization from it after the rotation);
    - every approval is consumed at most once, and the number of consumptions equals the number of authorizations;
    - each authorization verifies under the public key of the key id it names;
    - the chain verifies and each authorization's record hash is a recorded event.
    """
    g = Governance(tmp_path, database)
    try:
        g.registry.world.new_key("exe-2")
        hosts = [g.host(n, kids=["exe-1", "exe-2"]) for n in ("a", "b", "c")]
        calls = []
        for i in range(120):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{i}-{uuid.uuid4().hex[:6]}"
            _approve(hosts[0], approval, call)
            calls.append((call, approval))

        def rotate_and_republish():
            _wait_for_issuance(database, 30)
            before = _db_now(database)
            g.registry.rotate("exe-1", "exe-2")
            acknowledged = _db_now(database)
            # Hosts a and b receive the new registry; host c stays stale.
            for name in ("a", "b"):
                g.registry.publish(g.tmp / f"host-{name}" / "registry", ["exe-1", "exe-2"])
            return before, acknowledged

        results, (before, acknowledged) = _run_flood(hosts, calls, during=rotate_and_republish)

        auths = _issued(database)
        by_kid: dict[str, list] = {}
        for a in auths:
            by_kid.setdefault(a["payload"]["signing_key_id"], []).append(a)

        # The old key signs nothing after the rotation was acknowledged.
        assert all(a["issued_at"] <= acknowledged for a in by_kid.get("exe-1", [])), "old key signed after rotation"
        # The new key is used after the rotation, by the hosts that hold the new registry.
        assert any(a["issued_at"] >= before for a in by_kid.get("exe-2", [])), "the new key was never used"

        # The stale host refuses to issue after the rotation (its registry copy does not match the anchor).
        stale_refusals = [r for r in results if r[0] == 2 and r[1] != 200]
        assert stale_refusals, "the stale host must refuse, not sign"
        # Refused before the signature: either the key cannot be loaded from the stale copy, or the transaction's registry pin refuses.
        assert all(r[1] == 503 and ("AUTHORIZATION_KEY_UNAVAILABLE" in json.dumps(r[2]) or "REGISTRY_STALE" in json.dumps(r[2]))
                   for r in stale_refusals), stale_refusals[:2]

        # Approval consumption is single-use and matches the authorizations.
        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)), "an approval was consumed twice"
        assert len(auths) == len(consumed) == len(_authorized(results)), (len(auths), len(consumed), len(_authorized(results)))

        # Each authorization verifies under the public key of the key it names.
        for a in auths:
            kid = a["payload"]["signing_key_id"]
            _verify_authorization({"payload": a["payload"], "signature": a["signature"]}, g.registry.world.keys[kid][1])

        _chain_from_database(database, TENANT)
    finally:
        g.close()


def _status(host: Core, run: str, auth_id: str) -> tuple[int, dict]:
    return host.request("GET", f"/execution-authorizations/{run}/{auth_id}/status", key="pg-executor-key")


# ---- Key revocation during authorization issuance ------------------------------------------------------------------------------------


def test_key_revocation_during_issuance_stops_issuance_and_invalidates_earlier_authorizations(tmp_path, database):  # noqa: F811
    """The signing key is revoked while calls are in flight. Hosts a and b receive the revoked registry; host c stays stale.

    - no authorization is issued after the revocation was acknowledged;
    - after the revocation, hosts a and b refuse (the key is not active) and host c refuses (its registry is stale);
    - an authorization issued before the revocation reports `key_revoked` on a current host, and the status check refuses on the
      stale host (it cannot verify the registry, so it does not answer from it).
    """
    g = Governance(tmp_path, database)
    try:
        hosts = [g.host(n, kids=["exe-1"]) for n in ("a", "b", "c")]
        calls = []
        for i in range(120):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{i}-{uuid.uuid4().hex[:6]}"
            _approve(hosts[0], approval, call)
            calls.append((call, approval))

        def revoke_and_republish():
            _wait_for_issuance(database, 30)
            g.registry.revoke("exe-1")
            acknowledged = _db_now(database)
            for name in ("a", "b"):
                g.registry.publish(g.tmp / f"host-{name}" / "registry", ["exe-1"])
            return acknowledged

        results, acknowledged = _run_flood(hosts, calls, during=revoke_and_republish)

        auths = _issued(database)
        assert all(a["issued_at"] <= acknowledged for a in auths), "an authorization was issued after the revocation was acknowledged"
        assert all(a["payload"]["signing_key_id"] == "exe-1" for a in auths)
        after = [r for r in results if r[1] != 200]
        assert after, "calls must be refused once the key is revoked"
        assert all(r[1] in (400, 503) for r in after), after[:3]
        for a in auths:
            _verify_authorization({"payload": a["payload"], "signature": a["signature"]}, g.registry.world.keys["exe-1"][1])

        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)) == len(auths) == len(_authorized(results))

        # Status of an earlier authorization: a current host reports the key as revoked; the stale host refuses to answer.
        sample = auths[0]
        status, body = _status(hosts[0], RUN, sample["payload"]["authorization_id"])
        assert status == 200 and body.get("state") == "key_revoked", (status, body)
        status, body = _status(hosts[2], RUN, sample["payload"]["authorization_id"])
        assert status == 503 and "KEY_REGISTRY_UNAVAILABLE" in json.dumps(body), (status, body)
        _chain_from_database(database, TENANT)
    finally:
        g.close()


# ---- Policy activation during authorization issuance ---------------------------------------------------------------------------------


def test_policy_activation_during_issuance_stops_the_superseded_revision(tmp_path, database):  # noqa: F811
    """Hosts a and b serve policy revision 1. Revision 2 is activated while calls are in flight: a new host starts on revision 2, which
    anchors it in PostgreSQL. A second wave of calls then reaches every host. Invariants:

    - no authorization with revision 1 is issued after the activation was ready (the anchor commit precedes the new host's readiness);
    - after activation, the revision-1 hosts refuse with POLICY_REVISION_SUPERSEDED, and nothing they refuse is recorded;
    - the second wave is authorized only by revision 2 (the revision-1 hosts refuse it);
    - approvals are still consumed once.
    """
    g = Governance(tmp_path, database)
    bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
    try:
        hosts = [g.host(n) for n in ("a", "b")]

        def calls_for(count: int, approver_host: Core) -> list[tuple[str, str]]:
            out = []
            for i in range(count):
                approval = f"human_approved-{uuid.uuid4().hex}"
                call = f"call-{i}-{uuid.uuid4().hex[:6]}"
                _approve(approver_host, approval, call)
                out.append((call, approval))
            return out

        activated: list[Core] = []

        def activate():
            _wait_for_issuance(database, 5)
            v2 = g.host("v2", bundle=bundle_v2, kids=["exe-1"])
            activated.append(v2)
            return _db_now(database)

        # Phase 1: a flood while revision 2 starts.
        results1, ready_at = _run_flood(hosts, calls_for(120, hosts[0]), during=activate)
        # Phase 2: the second wave reaches every host, including the new revision.
        hosts.append(activated[0])
        results2, _ = _run_flood(hosts, calls_for(60, activated[0]))

        auths = _issued(database)
        by_revision: dict[str, list] = {}
        for a in auths:
            by_revision.setdefault(a["payload"]["policy_revision"], []).append(a)
        assert set(by_revision) == {"1", "2"}, f"both revisions must be issued: {sorted(by_revision)}"
        assert all(a["issued_at"] <= ready_at for a in by_revision["1"]), "revision 1 issued after the activation was ready"
        superseded = [r for r in results1 + results2 if r[1] == 409]
        assert superseded, "the revision-1 hosts must refuse once revision 2 is active"
        assert all("POLICY_REVISION_SUPERSEDED" in json.dumps(r[2]) for r in superseded), superseded[:2]
        # The second wave: only the revision-2 host authorizes.
        second_wave_ok = [r for r in results2 if r[1] == 200 and _authorization(r[2])]
        assert second_wave_ok and all(r[0] == 2 for r in second_wave_ok), [r[0] for r in second_wave_ok]
        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)) == len(auths)
        _chain_from_database(database, TENANT)
    finally:
        g.close()


def _policy_anchor(db_url: str, policy_id: str = "gov-policy"):
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select revision, digest_sha256 from policy_revision_anchor where policy_id = %s", (policy_id,)).fetchone()


# ---- Concurrent policy activations ----------------------------------------------------------------------------------------------------


def test_concurrent_policy_activations_leave_the_highest_revision_in_force(tmp_path, database):  # noqa: F811
    """Revisions 2 and 3 start at the same time. The anchor ends at revision 3 with revision 3's digest. A host that started on revision 2
    serves nothing once the anchor is at 3: it refuses at startup or refuses every call with POLICY_REVISION_SUPERSEDED."""
    from aigov_py.policy_bundle_signing import policy_payload_digest_sha256_hex
    from governance_fixture import policy_document

    g = Governance(tmp_path, database)
    try:
        bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
        bundle_v3 = g.issuer.bundle(tmp_path / "policy-v3.json", "3")
        started: dict[str, Core | str] = {}

        def start(name: str, bundle: Path) -> None:
            try:
                started[name] = g.host(name, bundle=bundle, kids=["exe-1"])
            except RuntimeError as exc:
                started[name] = f"refused: {exc}"

        threads = [threading.Thread(target=start, args=("v2", bundle_v2)), threading.Thread(target=start, args=("v3", bundle_v3))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert isinstance(started["v3"], Core), started["v3"]

        revision, digest = _policy_anchor(database)
        assert revision == 3, f"the anchor must end at revision 3, not {revision}"
        assert digest == policy_payload_digest_sha256_hex(policy_document("3")), "the anchored digest must be revision 3's"

        v2 = started["v2"]
        if isinstance(v2, Core):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{uuid.uuid4().hex[:6]}"
            _approve(started["v3"], approval, call)
            status, body = v2.post(_call_event(f"call-v2-{uuid.uuid4().hex}", call, approval))
            assert status == 409 and "POLICY_REVISION_SUPERSEDED" in json.dumps(body), (status, body)
        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:6]}"
        _approve(started["v3"], approval, call)
        status, body = started["v3"].post(_call_event(f"call-v3-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body)["payload"]["policy_revision"] == "3", (status, body)
        _chain_from_database(database, TENANT)
    finally:
        g.close()


def test_a_host_with_a_superseded_policy_bundle_refuses_to_start(tmp_path, database):  # noqa: F811
    """Once revision 2 is anchored, a host that is given revision 1 refuses to start: the anti-rollback check runs against the anchor."""
    g = Governance(tmp_path, database)
    try:
        bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
        g.host("v2", bundle=bundle_v2)
        assert _policy_anchor(database)[0] == 2
        with pytest.raises(RuntimeError, match="exited at start"):
            g.host("stale", bundle=g.bundle_v1)
    finally:
        g.close()


# ---- Concurrent registry updates ------------------------------------------------------------------------------------------------------


def test_concurrent_registry_updates_leave_one_consistent_log(tmp_path, database):  # noqa: F811
    """Two operators revoke two different keys from the same registry version at the same time. Exactly one update is applied; the
    other is refused with a version conflict. The log and the anchor agree, and a fresh reader loads the registry."""
    import multiprocessing

    from _registry_world import _commit_worker

    g = Governance(tmp_path, database)
    try:
        g.registry.world.new_key("exe-2")
        g.registry.world.register_pending("exe-2", identity="ops-admin")
        seed = g.registry.world.operators["ops-admin"]
        root = str(g.registry.root / "source")
        jobs = [(root, "ops-admin", seed, kid, g.db_url, g.registry.world.registry_id) for kid in ("exe-1", "exe-2")]
        # Both workers read the registry at the same version before either applies its revoke.
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(2) as pool:
            outcomes = pool.map(_commit_worker, jobs)
        assert sorted(outcomes).count("applied") == 1, outcomes

        # A fresh reader (as a Core instance would be) reads the log against the anchor. Exactly one key is revoked.
        reader = g.registry.world.reader()
        reader.refresh()
        statuses = {kid: reader.state.keys[kid].status for kid in ("exe-1", "exe-2")}
        assert sorted(statuses.values()) == ["active", "revoked"] or sorted(statuses.values()) == ["pending", "revoked"], statuses
        events = g.registry.world.events()
        assert _anchor_seq(database, g.registry.world.registry_id) == len(events), "the anchor must name the log's last event"
    finally:
        g.close()


def _anchor_seq(db_url: str, registry_id: str) -> int:
    import psycopg

    with psycopg.connect(db_url) as conn:
        return conn.execute("select seq from key_registry_anchor where registry_id = %s", (registry_id,)).fetchone()[0]


# ---- Process termination during a rotation -------------------------------------------------------------------------------------------


def test_process_termination_during_rotation_keeps_every_invariant(tmp_path, database):  # noqa: F811
    """A host is killed with SIGKILL after the rotation was published to it. The others continue. Invariants as in the rotation
    scenario: no old-key authorization after the rotation was acknowledged, approvals consumed once, every authorization verifies,
    and the chain verifies."""
    g = Governance(tmp_path, database)
    try:
        g.registry.world.new_key("exe-2")
        hosts = [g.host(n, kids=["exe-1", "exe-2"]) for n in ("a", "b", "c")]
        calls = []
        for i in range(60):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{i}-{uuid.uuid4().hex[:6]}"
            _approve(hosts[0], approval, call)
            calls.append((call, approval))

        def rotate_then_terminate():
            _wait_for_issuance(database, 5)
            g.registry.rotate("exe-1", "exe-2")
            acknowledged = _db_now(database)
            for name in ("a", "b"):
                g.registry.publish(g.tmp / f"host-{name}" / "registry", ["exe-1", "exe-2"])
            hosts[1].proc.kill()
            return acknowledged

        results, acknowledged = _run_flood(hosts, calls, during=rotate_then_terminate)

        auths = _issued(database)
        assert all(a["issued_at"] <= acknowledged for a in auths if a["payload"]["signing_key_id"] == "exe-1"), "old key after rotation"
        consumed = _consumed(database)
        assert len(consumed) == len(set(consumed)) == len(auths), (len(consumed), len(auths))
        for a in auths:
            kid = a["payload"]["signing_key_id"]
            _verify_authorization({"payload": a["payload"], "signature": a["signature"]}, g.registry.world.keys[kid][1])
        # Whatever the killed host had in flight is either recorded and answered, or not recorded at all.
        assert all(r[1] in (0, 200, 400, 503) for r in results), {r[1] for r in results}
        _chain_from_database(database, TENANT)
    finally:
        g.close()


# ---- Stale state during recovery ---------------------------------------------------------------------------------------------------


def test_a_stale_host_recovers_only_after_it_holds_the_current_registry(tmp_path, database):  # noqa: F811
    """After a rotation, host c still holds the old registry copy and refuses. Once the current registry is published to it and it
    restarts, it issues with the new key. Nothing is issued from the stale copy."""
    g = Governance(tmp_path, database)
    try:
        g.registry.world.new_key("exe-2")
        hosts = {n: g.host(n, kids=["exe-1", "exe-2"]) for n in ("a", "c")}
        g.registry.rotate("exe-1", "exe-2")
        g.registry.publish(g.tmp / "host-a" / "registry", ["exe-1", "exe-2"])

        approval = f"human_approved-{uuid.uuid4().hex}"
        call = f"call-{uuid.uuid4().hex[:6]}"
        _approve(hosts["a"], approval, call)
        status, body = hosts["c"].post(_call_event(f"call-stale-{uuid.uuid4().hex}", call, approval))
        assert status == 503 and ("REGISTRY_STALE" in json.dumps(body) or "AUTHORIZATION_KEY_UNAVAILABLE" in json.dumps(body)), (status, body)
        assert _consumed(database) == [], "a refused call must not consume the approval"

        # Recovery: the current registry reaches host c, and c restarts.
        hosts["c"].close()
        hosts["c"] = g.host("c", kids=["exe-1", "exe-2"])
        status, body = hosts["c"].post(_call_event(f"call-recovered-{uuid.uuid4().hex}", call, approval))
        assert status == 200 and _authorization(body), (status, body)
        assert _authorization(body)["payload"]["signing_key_id"] == "exe-2"
        assert len(_consumed(database)) == len(set(_consumed(database)))
        _chain_from_database(database, TENANT)
    finally:
        g.close()


# ---- Simultaneous policy activation and key rotation -------------------------------------------------------------------------------


def test_simultaneous_policy_activation_and_key_rotation_bind_each_authorization_to_both(tmp_path, database):  # noqa: F811
    """Revision 2 and a key rotation happen during one flood. Every authorization carries the policy revision that was in force when it was
    recorded and the key that was active then. Revision 1 and the old key are not used after their replacements took effect."""
    g = Governance(tmp_path, database)
    bundle_v2 = g.issuer.bundle(tmp_path / "policy-v2.json", "2")
    try:
        g.registry.world.new_key("exe-2")
        hosts = [g.host(n, kids=["exe-1", "exe-2"]) for n in ("a", "b")]
        calls = []
        for i in range(160):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-{i}-{uuid.uuid4().hex[:6]}"
            _approve(hosts[0], approval, call)
            calls.append((call, approval))
        activated: list[Core] = []

        def change_both():
            _wait_for_issuance(database, 5)
            g.registry.rotate("exe-1", "exe-2")
            rotated = _db_now(database)
            for name in ("a", "b"):
                g.registry.publish(g.tmp / f"host-{name}" / "registry", ["exe-1", "exe-2"])
            activated.append(g.host("v2", bundle=bundle_v2, kids=["exe-1", "exe-2"]))
            activated_at = _db_now(database)
            hosts.append(activated[0])
            return rotated, activated_at

        results, (rotated, activated_at) = _run_flood(hosts, calls, during=change_both)
        # Second wave: every host, including the revision-2 host, approved by that host.
        wave = []
        for i in range(60):
            approval = f"human_approved-{uuid.uuid4().hex}"
            call = f"call-w2-{i}-{uuid.uuid4().hex[:6]}"
            _approve(activated[0], approval, call)
            wave.append((call, approval))
        results2, _ = _run_flood(hosts, wave)
        results = results + results2

        auths = _issued(database)
        for a in auths:
            rev, kid = a["payload"]["policy_revision"], a["payload"]["signing_key_id"]
            if rev == "1":
                assert a["issued_at"] <= activated_at, "revision 1 after the activation was ready"
            if kid == "exe-1":
                assert a["issued_at"] <= rotated, "the old key after the rotation was acknowledged"
        assert {a["payload"]["policy_revision"] for a in auths} <= {"1", "2"}
        assert any(a["payload"]["policy_revision"] == "2" for a in auths), "revision 2 must issue during the run"
        assert any(a["payload"]["signing_key_id"] == "exe-2" for a in auths), "the new key must issue during the run"
        assert len(_consumed(database)) == len(set(_consumed(database))) == len(auths)
        for a in auths:
            _verify_authorization({"payload": a["payload"], "signature": a["signature"]}, g.registry.world.keys[a["payload"]["signing_key_id"]][1])
        _chain_from_database(database, TENANT)
    finally:
        g.close()
