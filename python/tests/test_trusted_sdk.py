"""The public trusted-execution SDK (``aigov_py.trusted``): checks that need no running Core.

They pin the security contract (the argument digest and the authorization domain), exercise each refusal the executor
makes before it contacts Core, check that a reservation is single-use under concurrency, and check the launcher's
safety rules. The package must not depend on ``examples/``; a subprocess test checks that.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
from aigov_py.canonical_json import canonical_bytes
from aigov_py.crypto_trust import payload_digest
from aigov_py.trusted import (
    ExecutionStore,
    Executor,
    Refused,
    ToolSpec,
    args_binding_hash,
    build_policy_document,
    migrate,
    provision,
    tool_registry,
)
from aigov_py.trusted.launch import prepare_state_dir
from nacl.signing import SigningKey

REPO_ROOT = Path(__file__).resolve().parents[2]

# Digests recorded from the reference implementation before the SDK existed. A change to the binding breaks these.
GOLDEN = [
    (
        ToolSpec("read_repo_metadata", "repo:read", "read", "repo_id"),
        {"repo_id": "acme/app"},
        "18277f1c6c82e640459f369b81e625f792ddbdd52bd32dda1813fcd951ba6b44",
    ),
    (
        ToolSpec("create_file", "repo:write", "write", "repo_id"),
        {"repo_id": "acme/app", "path": "docs/A.md", "content": "v1"},
        "90d72bec0a0584d5a769466091f5e0298c03a050a16d0e2c9baa211f08e91131",
    ),
    (
        ToolSpec("create_file", "repo:write", "write", "repo_id"),
        {"repo_id": "acme/app", "path": "docs/A.md", "content": "ünïcode ✓", "n": 2},
        "e1a59d17f4bc8d4fdd86f2b44af66ff4a87392bae93a6b797ce4dc0880feb0a0",
    ),
    (
        ToolSpec("deploy_pilot", "deploy:staging", "write", "environment"),
        {"environment": "staging", "version": 3},
        "0b060669db6bfc935d2fd9f49a5bade726e1f4777abb1ea8cd25de0292c52de9",
    ),
    (
        ToolSpec("create_file", "repo:write", "write", "repo_id"),
        {"path": "no-resource.md"},
        "ba8054153278c3c67b7d9588dd0a8b2739beb7334a630148b7b0d5ecc02476f0",
    ),
]


def _store(path: Path) -> ExecutionStore:
    """Apply the executor store migration to a fresh file, as an operator does before first use."""

    path.parent.mkdir(parents=True, exist_ok=True)
    migrate(path, backup_dir=None)
    return ExecutionStore(path)


def test_a_store_without_the_migration_refuses_to_start():
    from aigov_py.trusted import ExecutionStoreSchemaError

    with (
        tempfile.TemporaryDirectory() as tmp,
        pytest.raises(ExecutionStoreSchemaError, match="migrate"),
    ):
        ExecutionStore(Path(tmp) / "fresh.sqlite")


def test_the_migration_creates_the_table_once_and_is_idempotent():

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "m.sqlite"
        migrate(path, backup_dir=None)
        migrate(path, backup_dir=None)  # re-running is safe
        ExecutionStore(path)  # now starts


@pytest.mark.parametrize("spec, args, expected", GOLDEN)
def test_argument_digest_matches_the_recorded_reference_value(spec, args, expected):
    assert args_binding_hash(spec, args) == expected


def test_digest_changes_with_any_bound_field():
    spec = ToolSpec("create_file", "repo:write", "write", "repo_id")
    base = {"repo_id": "r", "path": "a", "content": "x"}
    digest = args_binding_hash(spec, base)
    assert args_binding_hash(spec, {**base, "content": "y"}) != digest
    assert args_binding_hash(spec, {**base, "repo_id": "s"}) != digest
    assert (
        args_binding_hash(
            ToolSpec("create_file", "repo:admin", "write", "repo_id"), base
        )
        != digest
    )
    assert (
        args_binding_hash(ToolSpec("other", "repo:write", "write", "repo_id"), base)
        != digest
    )


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"name": "", "action": "a", "kind": "read"}, "name"),
        ({"name": "t", "action": "", "kind": "read"}, "action"),
        ({"name": "t", "action": "a", "kind": "delete"}, "kind"),
        (
            {"name": "t", "action": "a", "kind": "read", "resource_key": ""},
            "resource_key",
        ),
    ],
)
def test_tool_spec_rejects_invalid_definitions(kwargs, message):
    with pytest.raises(ValueError, match=message):
        ToolSpec(**kwargs)


def test_tool_registry_rejects_duplicates_and_non_specs():
    spec = ToolSpec("t", "a", "read")
    with pytest.raises(ValueError, match="duplicate"):
        tool_registry([spec, spec])
    with pytest.raises(TypeError):
        tool_registry(["t"])


def test_policy_allowlists_and_approval_gates_are_built_from_the_arguments():
    doc = build_policy_document(
        policy_id="p",
        issuer_id="i",
        issuer_display_name="I",
        created_at_utc="2026-01-01T00:00:00Z",
        read_tools=["r1"],
        write_tools=["w1"],
        approvers=["a@example.test"],
        approval_max_age_seconds=45,
    )
    events = doc["ingest_rules"]["event_types"]
    approved = {g["type"]: g for g in events["human_approved"]["gates"]}
    assert approved["requires_approver_allowlist"]["allowlist"] == ["a@example.test"]
    assert approved["requires_principal_relation"]["relation"] == "distinct"
    # A consequential operation is committed under its tool's name with its own authorization and approval (Core verifies both and
    # consumes the approval under its lock). The policy names the model version; it no longer carries the legacy approval linkage.
    assert events["model_promoted"]["schema"]["required_nonempty_strings"] == ["model_version_id"]
    assert "consequential_tool_call" not in events
    assert events["tool_call"]["gates"][0]["allowed"] == ["r1"]
    assert doc["ingest_rules"]["unknown_event_types"] == {"behavior": "reject"}


# The executor's authorization tests moved to test_trusted_executor_hybrid.py: they verify hybrid bundles, not the retired format.


def test_a_reservation_is_single_use_under_concurrent_attempts():
    with tempfile.TemporaryDirectory() as tmp:
        store = _store(Path(tmp) / "s.sqlite")
        wins: list[bool] = []
        lock = threading.Lock()

        def attempt():
            ok = store.reserve(
                authorization_id="auth_race",
                run_id="r",
                tool="create_file",
                digest="d",
                signed_json="{}",
                now=datetime.now(UTC).isoformat(),
            )
            with lock:
                wins.append(ok)

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert wins.count(True) == 1
        assert store.row("auth_race")["state"] == "reserved"


def test_provisioning_gives_each_principal_its_own_key_and_role():
    doc = build_policy_document(
        policy_id="p",
        issuer_id="i",
        issuer_display_name="I",
        created_at_utc="2026-01-01T00:00:00Z",
        read_tools=[],
        write_tools=["create_file"],
        approvers=["a@example.test"],
    )
    with tempfile.TemporaryDirectory() as tmp:
        built = provision(
            Path(tmp),
            tenant="t",
            approvers={"a": "a@example.test"},
            agent_identity="agent:one",
            executor_identity="executor:one",
            policy_document=doc,
            policy_issuer_id="i",
            policy_signer="s",
            policy_created_at_utc="2026-01-01T00:00:00Z",
            policy_expires_at_utc="2999-01-01T00:00:00Z",
        )
        # Core gets the seed file and the trust files; no seed is in the environment, and none is in the state the agent reads.
        assert "AIGOV_EXECUTION_AUTH_SIGNING_SEED_HEX" not in built["env"]
        seed_file = Path(built["env"]["AIGOV_AUTHORIZATION_SEED_FILE"])
        assert seed_file.stat().st_mode & 0o777 == 0o600
        assert len(seed_file.read_text(encoding="utf-8").split()) == 6
        # The authorization trust reaches Core only as a signed manifest, anchored at startup. The retired direct trust file is not set.
        assert "AIGOV_AUTHORIZATION_TRUST_FILE" not in built["env"]
        manifest = json.loads(Path(built["env"]["AIGOV_TRUST_MANIFEST_FILE"]).read_text(encoding="utf-8"))
        assert built["env"]["AIGOV_TRUST_BOOTSTRAP_VERSION"] == "1"
        assert built["env"]["AIGOV_TRUST_BOOTSTRAP_DIGEST"] == payload_digest(manifest["payload"])
        trust = manifest["payload"]["trust"]
        purposes = sorted(i["keys"][0]["purposes"][0] for i in trust["issuers"] if i["issuer_id"].startswith("core-authorization/"))
        assert purposes == ["approval_revocation", "authorization_revocation", "execution_authorization"]
        state_text = json.dumps(built["state"])
        for seed in seed_file.read_text(encoding="utf-8").split():
            assert seed not in state_text
        for root_seed in (built["secrets"]["trust_root_ed25519_seed_hex"], built["secrets"]["trust_root_ml_dsa_65_seed_hex"]):
            assert root_seed not in state_text and root_seed not in json.dumps(built["env"])
        assert "ed25519_seed_hex" not in state_text
        assert "gateway_ed25519_seed_hex" not in state_text
        assert "authorization_public_key" not in built["state"]
        assert built["state"]["authorization_trust"]["schema"] == "aigov.crypto_trust.v3"
    keys = built["state"]["keys"]
    assert len(set(keys.values())) == len(keys)
    principals = json.loads(built["env"]["AIGOV_PRINCIPALS_JSON"])
    assert sorted(p["role"] for p in principals.values()) == [
        "agent",
        "approver",
        "executor",
    ]


def test_provisioning_refuses_shared_identities_and_bad_ttl():
    doc = {"schema": "aigov.policy.v1"}
    with tempfile.TemporaryDirectory() as tmp:
        base = {
            "tenant": "t",
            "approvers": {"a": "a@example.test"},
            "policy_document": doc,
            "policy_issuer_id": "i",
            "policy_signer": "s",
            "policy_created_at_utc": "2026-01-01T00:00:00Z",
            "policy_expires_at_utc": "2999-01-01T00:00:00Z",
        }
        with pytest.raises(ValueError, match="different"):
            provision(
                Path(tmp) / "x", agent_identity="same", executor_identity="same", **base
            )
        with pytest.raises(ValueError, match="different"):
            provision(
                Path(tmp) / "y",
                agent_identity="a@example.test",
                executor_identity="executor:one",
                **base,
            )
        with pytest.raises(ValueError, match="auth_ttl"):
            provision(
                Path(tmp) / "z",
                agent_identity="agent:one",
                executor_identity="executor:one",
                auth_ttl_seconds=0,
                **base,
            )


def test_a_state_directory_without_the_marker_is_never_removed():
    with tempfile.TemporaryDirectory() as tmp:
        foreign = Path(tmp) / "not-ours"
        foreign.mkdir()
        (foreign / "precious.txt").write_text("keep me")
        with pytest.raises(RuntimeError, match="not created by AIGov"):
            prepare_state_dir(foreign)
        assert (foreign / "precious.txt").read_text() == "keep me"
        assert (foreign / "precious.txt").exists()


def test_the_public_package_does_not_import_examples():
    code = (
        "import sys\n"
        "import aigov_py.trusted\n"
        "bad = [m for m in sys.modules if m.startswith(('aigov_agent_reference', 'sandboxed_tools', "
        "'tool_gateway', 'execution_token', 'examples'))]\n"
        "print('BAD' if bad else 'CLEAN', bad)\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tempfile.gettempdir(),
        capture_output=True,
        text=True,
        check=True,
        env={"PYTHONPATH": str(REPO_ROOT / "python")},
    )
    assert out.stdout.strip().startswith("CLEAN"), out.stdout + out.stderr
