"""One legitimate deployment, shared by any number of Core processes (the configured-authority harness).

The deployment is provisioned once by the trusted SDK (approver identities and keys, the identity gateway's key, the signed policy and the
signed trust manifest). Every Core started from it gets the same material, the same PostgreSQL database and its own ledger directory, so
the processes are one authority with several hosts. Approvals go through the real lifecycle: the approver signs, the gateway attests,
Core records (POST /v1/approvals), and an authorization is issued (POST /v1/authorizations) and committed (POST /evidence).

Test-only: the seeds and keys are fixed by the SDK's test provisioning, and nothing here is used outside the test suites.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "examples" / "model-promotion-quickstart"))

from aigov_py.trusted import ApprovalChannel, ApproverKey  # noqa: E402
from aigov_py.trusted.core import CoreClient  # noqa: E402
from aigov_py.trusted.integration import Integration, IntegrationConfig  # noqa: E402
from aigov_py.trusted.store_admin import migrate  # noqa: E402
from gateway_stand_in import GatewayFixture  # noqa: E402

GATEWAY_ISSUER = "identity-gateway"
CORE_BIN = Path(os.environ.get("AIGOV_TEST_CORE_BIN", ROOT / "rust" / "target" / "release" / "aigov_audit"))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RunningCore:
    """One Core process of a deployment. ``close`` stops it, as an operator would."""

    def __init__(self, name: str, url: str, proc: subprocess.Popen, ledger: Path) -> None:
        self.name, self.url, self.proc, self.ledger = name, url, proc, ledger

    def kill(self) -> None:
        """Stops the process as a crash would (no graceful shutdown)."""
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class Deployment:
    """The shared material and database. ``config`` is the SDK's IntegrationConfig for the tenant and its approvers."""

    def __init__(self, root: Path, database_url: str, config: IntegrationConfig, *, core_bin: Path = CORE_BIN) -> None:
        self.root = Path(root)
        self.database_url = database_url
        self.config = config
        self.core_bin = core_bin
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.built = config.generate(self.state_dir)
        self.state = dict(self.built["state"])
        self.secrets = dict(self.built["secrets"])
        self.cores: list[RunningCore] = []

    def start_core(self, name: str, extra_env: dict[str, str | None] | None = None, *, core_bin: Path | None = None) -> RunningCore:
        """Start one Core of this deployment. Every Core reads the same seed file, trust root and manifest. ``core_bin`` may name the
        fault-injection build for a crash-point test; the material and the database are the deployment's."""
        binary = Path(core_bin) if core_bin is not None else self.core_bin
        if not binary.is_file():
            raise RuntimeError(f"no Core binary at {binary}; set AIGOV_TEST_CORE_BIN")
        ledger = self.root / f"ledger-{name}"
        ledger.mkdir(parents=True, exist_ok=True)
        port = _free_port()
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "AIGOV_DATABASE_URL")}
        env.update({
            **self.built["env"],
            "AIGOV_BIND": f"127.0.0.1:{port}",
            "AIGOV_DATABASE_URL": self.database_url,
            "AIGOV_LEDGER_BACKEND": "postgres",
            "AIGOV_LEDGER_DIR": str(ledger),
            "AIGOV_DB_DURABILITY": "single_node",
            "AIGOV_AUTO_MIGRATE": "1",
        })
        for key, value in (extra_env or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        log = open(self.root / f"core-{name}.log", "w", encoding="utf-8")  # noqa: SIM115 - lives with the process
        proc = subprocess.Popen([str(binary)], env=env, stdout=log, stderr=subprocess.STDOUT, cwd=self.root)
        url = f"http://127.0.0.1:{port}"
        deadline = time.time() + 60
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Core {name} exited at start with {proc.returncode}: {(self.root / f'core-{name}.log').read_text(errors='replace')[-800:]}")
            try:
                if urllib.request.urlopen(url + "/health", timeout=2).status == 200:
                    core = RunningCore(name, url, proc, ledger)
                    self.cores.append(core)
                    return core
            except OSError:
                pass
            time.sleep(0.2)
        proc.kill()
        raise RuntimeError(f"Core {name} did not become healthy")

    def close(self) -> None:
        for core in self.cores:
            core.close()

    # ---- the approval lifecycle, through the real channel ----------------------------------------------------------------

    def approve(self, core: RunningCore, approval_id: str, promotion: dict[str, Any], *, approver: str | None = None, tool: str = "model_promoted") -> dict[str, Any]:
        """The approver signs the promotion and the gateway attests the human; Core records the approval. Returns the approval artifact."""
        approver = approver or next(iter(self.config.approvers))
        channel = ApprovalChannel(
            CoreClient(core.url, self.state["keys"][approver], actor=self.state["approver_identities"][approver], system="deployment"),
            tenant=self.config.tenant,
            principal=self.state["approver_principals"][approver],
            subject=self.state["approver_identities"][approver],
            key=self._approver_key(approver),
            gateway=GatewayFixture(self.secrets["gateway_ed25519_seed_hex"], issuer=GATEWAY_ISSUER, key_id="gw-1"),
            trust_document=self.state["authorization_trust"],
        )
        return channel.approve(approval_id=approval_id, promotion_payload=promotion, tool=tool)

    def revoke(self, core: RunningCore, approval_id: str, *, reason: str = "withdrawn", approver: str | None = None) -> tuple[int, dict[str, Any]]:
        """The approver revokes a recorded approval through the gateway (contract 3.4). Returns Core's status and body."""
        import urllib.error
        from datetime import UTC, datetime

        from aigov_py import authorization_hybrid as ah

        approver = approver or next(iter(self.config.approvers))
        gateway = GatewayFixture(self.secrets["gateway_ed25519_seed_hex"], issuer=GATEWAY_ISSUER, key_id="gw-1")
        assertion = gateway.assert_identity(
            subject=self.state["approver_identities"][approver],
            tenant=self.config.tenant,
            tool="approval_revocation",
            args_binding_hash=ah.payload_digest({"approval_id": approval_id}),
            now=datetime.now(UTC),
        )
        body = json.dumps({"approval_id": approval_id, "reason": reason, "identity_assertion": assertion}).encode()
        req = urllib.request.Request(
            core.url + "/v1/approval-revocations",
            data=body,
            headers={"Authorization": f"Bearer {self.state['keys'][approver]}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def _approver_key(self, approver: str) -> ApproverKey:
        material = self.secrets["approvers"][approver]
        return ApproverKey(bytes.fromhex(material["ed25519_seed_hex"]), bytes.fromhex(material["ml_dsa_65_seed_hex"]), material["signer_issuer_id"])

    def integration(self, core: RunningCore, name: str, performer: Callable[..., Any], run_id: str, *, fencing: Any | None = None) -> Integration:
        """An executor-side integration bound to one Core. Each has its own executor store. ``fencing`` is the quorum's authority: an
        executor without it refuses an authorization that carries a fencing epoch (it cannot confirm the epoch)."""
        out = self.root / f"executor-{name}"
        out.mkdir(parents=True, exist_ok=True)
        migrate(out / "executor.sqlite", backup_dir=None)
        return Integration(self.config, core.url, self.state, out, performer, run_id=run_id, fencing=fencing)
