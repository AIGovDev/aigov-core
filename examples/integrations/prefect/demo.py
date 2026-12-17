"""Loopback-only Prefect demonstration; only disposable synthetic SQLite is touched."""

import argparse
import asyncio
from contextlib import closing
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import sqlite3
import tempfile
from typing import Literal
from urllib.parse import urlparse
from uuid import uuid4

from prefect import flow, get_run_logger, task
from prefect.flow_runs import pause_flow_run
from prefect.input import RunInput
from prefect.settings import PREFECT_API_URL
from pydantic import Field

TICKET = "DEMO-1"
TARGET = "resolved"
Scenario = Literal["effect", "no_effect", "unreadable"]


class Approval(RunInput):
    decision: Literal["approve", "deny"]
    intent_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


def guard_local_api():
    url = PREFECT_API_URL.value()
    try:
        p = urlparse(url)
        if p.scheme == "http" and ipaddress.ip_address(p.hostname).is_loopback and not p.username:
            return
    except (ValueError, TypeError):
        pass
    raise RuntimeError("Start a local Prefect API and use its numeric loopback URL")


def initialize(db):
    with closing(sqlite3.connect(db)) as con, con:
        con.execute("CREATE TABLE tickets(id TEXT PRIMARY KEY, status TEXT, version INTEGER, operation TEXT)")
        con.execute("INSERT INTO tickets VALUES(?, 'open', 0, NULL)", (TICKET,))


@task(cache_policy=None, persist_result=False, retries=0)
def attempt_update(db: Path, operation: str, scenario: Scenario):
    with closing(sqlite3.connect(db)) as con, con:
        if scenario != "no_effect":
            con.execute(
                "UPDATE tickets SET status=?, version=version+1, operation=? WHERE id=? AND version=0",
                (TARGET, operation, TICKET),
            )
    # Deliberately reports success in each fixture; the observer ignores this value.
    return "reported_success"


@task(cache_policy=None, persist_result=False, retries=0)
def observe_read_only(db: Path, operation: str):
    try:
        uri = db.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as con:
            row = con.execute("SELECT status, version, operation FROM tickets WHERE id=?", (TICKET,)).fetchone()
    except sqlite3.Error:
        return "UNKNOWN"
    if row == (TARGET, 1, operation):
        return "OBSERVED_EFFECT"
    if row == ("open", 0, None):
        return "APPROVED_NO_EFFECT"
    return "UNKNOWN"


def fingerprint(intent):
    return sha256(json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@flow(name="approved-ticket-effect", flow_run_name="{operation}", retries=0, persist_result=False)
async def verify_ticket(operation: str, scenario: Scenario, pause_seconds: int = 120):
    guard_local_api()
    intent = {"ticket": TICKET, "expected_version": 0, "target": TARGET, "operation": operation}
    digest = fingerprint(intent)
    with tempfile.TemporaryDirectory(prefix="prefect-effect-fixture-") as directory:
        db = Path(directory) / "ticket.sqlite"
        initialize(db)
        get_run_logger().info("Synthetic intent %s; approval digest: %s", intent, digest)
        approved = await pause_flow_run(
            wait_for_input=Approval.with_initial_data(intent_sha256=digest),
            timeout=pause_seconds,
            poll_interval=1,
        )
        if approved.decision != "approve" or approved.intent_sha256 != digest:
            return {"approval": "DENIED_OR_MISMATCHED", "attempt": "NOT_ATTEMPTED",
                    "observation": "NOT_ATTEMPTED"}
        claim = attempt_update(db, operation, scenario)
        source = db.with_name("unavailable.sqlite") if scenario == "unreadable" else db
        return {"approval": "APPROVED_INTENT", "attempt": claim,
                "observation": observe_read_only(source, operation)}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("scenario", choices=["effect", "no_effect", "unreadable"])
    p.add_argument("--operation", default=None, help="unique demo run name")
    a = p.parse_args()
    guard_local_api()
    print(json.dumps(asyncio.run(verify_ticket(a.operation or str(uuid4()), a.scenario))))
