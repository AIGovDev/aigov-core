#!/usr/bin/env python3
"""Exercise real Core authorization on a fresh synthetic ticket database."""

from __future__ import annotations

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")

import argparse
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from contextlib import closing, contextmanager
from importlib.metadata import version
from pathlib import Path
from uuid import uuid4

CORE_SHA256 = "1e22e22af1af6a5fcbd91b9b0c2cec72db2beb8570801353444b49a4990606c9"
CORE_COMMIT = "b5c898ec5218e21e39a0e42031c149a6f3a33e9d"
TOOL = "resolve_ticket"
ARGS = {"ticket_id": "T-17"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_ready(process, probe, label, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        require(process.poll() is None, f"{label} exited before readiness")
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{label} did not become ready in {timeout}s")


@contextmanager
def process(args, log, env):
    with log.open("wb") as stream:
        child = subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT, env=env)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def snapshot(path):
    # Read the committed resource separately from the performer response.
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return (
            db.execute("SELECT state FROM tickets WHERE id='T-17'").fetchone()[0],
            db.execute("SELECT count(*) FROM effects").fetchone()[0],
        )


def exercise(config, url, state, root):
    from aigov_py.trusted import Decision, Integration, migrate

    store = root / "tickets.sqlite"
    with sqlite3.connect(store) as db:
        db.execute("CREATE TABLE tickets(id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        db.execute("CREATE TABLE effects(id TEXT PRIMARY KEY)")
        db.execute("INSERT INTO tickets VALUES ('T-17', 'pending')")

    def perform(tool, args, execution_id):
        require(tool == TOOL and args == ARGS, "Unexpected synthetic tool invocation")
        with sqlite3.connect(store) as db:
            changed = db.execute(
                "UPDATE tickets SET state='resolved' WHERE id=? AND state='pending'",
                (args["ticket_id"],),
            ).rowcount
            if changed:
                db.execute("INSERT INTO effects VALUES (?)", (execution_id,))
        return {"success": True, "data": {"changed": bool(changed)}}

    results = []
    for case, approved, expected, effects in (
        ("rejected", False, "DENY", 0),
        ("approved", True, "ALLOW", 1),
        ("approved_noop", True, "ALLOW", 0),
        ("core_unavailable", True, "INDETERMINATE", 0),
    ):
        before = snapshot(store)
        work = root / case
        work.mkdir()
        migrate(work / "executor.sqlite", backup_dir=None)
        integration = Integration(config, url, state, work, perform)
        call_id = str(uuid4())
        request = integration.request_approval(TOOL, ARGS, call_id)
        require(
            request.decision is Decision.ALLOW and request.event_id, "Request rejected"
        )
        review = integration.approve(
            "reviewer", request, TOOL, ARGS, call_id, approve=approved
        )
        require(
            review.decision is Decision.ALLOW and review.event_id, "Review rejected"
        )
        require(snapshot(store) == before, "Review or proposal changed state")
        view = (
            integration.unreachable_view()
            if case == "core_unavailable"
            else integration
        )
        decision = view.call(TOOL, ARGS, call_id, review.event_id)
        require(
            decision.decision.value == expected,
            f"{case}: unexpected {decision.decision.value}",
        )
        executed = receipt = False
        grants = []
        if decision.decision is Decision.ALLOW:
            require(bool(decision.authorization), "ALLOW without signed authorization")
            grants.append(decision.authorization)
            out = integration.execute(TOOL, ARGS, decision)
            executed, receipt = out.executed, out.receipt_recorded
        else:
            require(not decision.authorization, "Non-ALLOW issued authorization")
        require(
            executed == receipt == (expected == "ALLOW"),
            f"{case}: execution/receipt mismatch",
        )
        after = snapshot(store)
        require(after[1] - before[1] == effects, f"{case}: wrong observed effect count")
        require(
            after[0] == ("pending" if case == "rejected" else "resolved"),
            f"{case}: wrong ticket state",
        )
        checks = integration.verify(grants)
        require(
            bool(checks) and all(c["ok"] for c in checks),
            f"{case}: evidence verification failed",
        )
        export = integration.export()
        receipts = [
            e
            for e in export.get("evidence_events", [])
            if e.get("event_type") == "execution_receipt"
        ]
        require(
            len(receipts) == int(receipt), f"{case}: recorded receipt count mismatch"
        )
        result = {
            "case": case,
            "decision": decision.decision.value,
            "reason": decision.reason,
            "executed": executed,
            "receipt_recorded": receipt,
            "observed_effects": after[1] - before[1],
            "observed_state": after[0],
            "evidence_checks": len(checks),
        }
        results.append(result)
        print(json.dumps(result, sort_keys=True), flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument(
        "--pg-bin",
        required=True,
        type=Path,
        help="directory containing postgres and initdb",
    )
    parser.add_argument(
        "--pg-share",
        type=Path,
        help="optional location of PostgreSQL share files for relocated binaries",
    )
    args = parser.parse_args()
    require(__debug__, "Do not run with Python optimization enabled")
    binary = args.binary.resolve(strict=True)
    pg = args.pg_bin.resolve(strict=True)
    with binary.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(
        actual == CORE_SHA256, "Unexpected Core binary digest; use the pinned CI build"
    )
    require(version("aigov-py") == "0.4.0rc1", "Unexpected SDK version")
    # Ignore inherited deployment settings and proxy configuration for this synthetic-only run.
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AIGOV_", "PG", "DATABASE_")) and "proxy" not in k.lower()
    }
    env.update(NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    os.environ.clear()
    os.environ.update(env)

    from aigov_py.trusted import IntegrationConfig, Tool

    started = time.monotonic()
    config = IntegrationConfig(
        tenant="quickstart",
        policy_id="quickstart",
        tools=(Tool(TOOL, "ticket:resolve", "write", resource_key="ticket_id"),),
        approvers={"reviewer": "reviewer@example.test"},
        agent_identity="agent:quickstart",
        executor_identity="executor:quickstart",
        approval_max_age_seconds=300,
        auth_ttl_seconds=120,
    )
    with tempfile.TemporaryDirectory(prefix="aigov-quickstart-") as tmp:
        root = Path(tmp)
        password = secrets.token_hex(24)
        pwfile = root / "pg-password"
        pwfile.write_text(password + "\n")
        pwfile.chmod(0o600)
        pg_data = root / "pgdata"
        init = [
            str(pg / "initdb"),
            "-D",
            str(pg_data),
            "-U",
            "aigovdemo",
            "--auth=scram-sha-256",
            "--pwfile=" + str(pwfile),
            "--no-locale",
            "-E",
            "UTF8",
        ]
        if args.pg_share:
            init += ["-L", str(args.pg_share.resolve(strict=True))]
        subprocess.run(init, env=env, check=True, stdout=subprocess.DEVNULL, timeout=60)
        pwfile.unlink()
        pg_port, core_port = free_port(), free_port()
        while pg_port == core_port:
            core_port = free_port()

        def db_ready():
            with socket.create_connection(("127.0.0.1", pg_port), timeout=0.5):
                return True

        # No user database URL: the only target is the freshly initialized localhost instance.
        with process(
            [
                str(pg / "postgres"),
                "-D",
                str(pg_data),
                "-h",
                "127.0.0.1",
                "-p",
                str(pg_port),
                "-k",
                "",
            ],
            root / "pg.log",
            env,
        ) as db_process:
            wait_ready(db_process, db_ready, "PostgreSQL")
            core = root / "core"
            core.mkdir()
            ledger = core / "ledger"
            ledger.mkdir()
            built = config.generate(core)
            local_url = f"http://127.0.0.1:{core_port}"
            core_env = {
                **env,
                **built["env"],
                "AIGOV_BIND": f"127.0.0.1:{core_port}",
                "AIGOV_DATABASE_URL": f"postgres://aigovdemo:{password}@127.0.0.1:{pg_port}/postgres",
                "AIGOV_LEDGER_DIR": str(ledger),
            }

            def core_ready():
                with urllib.request.urlopen(
                    local_url + "/health", timeout=1
                ) as response:
                    return response.status == 200

            with process([str(binary)], root / "core.log", core_env) as core_process:
                wait_ready(core_process, core_ready, "Core")
                rows = exercise(config, local_url, built["state"], root)
    print(
        json.dumps(
            {
                "core_commit": CORE_COMMIT,
                "scenarios": len(rows),
                "evidence_checks": sum(r["evidence_checks"] for r in rows),
                "elapsed_seconds": round(time.monotonic() - started, 2),
                "status": "PASS",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
