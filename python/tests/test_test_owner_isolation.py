"""Two concurrent test invocations cannot delete each other's databases, even when both inherit the same owner identifier.

Each process claims its owner through an exclusive lock (pg_guard.claim_owner). A second process that inherits an owner held by a
live first process generates its own. Its session-end cleanup therefore drops only its own databases. This test runs the two
processes against the real admin server and checks that the first process's database survives the second process's cleanup.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

import pg_guard

ADMIN = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
TESTS_DIR = Path(__file__).resolve().parent

SCRIPT = textwrap.dedent(
    """
    import os, sys, time
    sys.path.insert(0, {tests!r})
    import psycopg
    import pg_guard as g

    admin = os.environ["AIGOV_TEST_PG_ADMIN_URL"]
    hold = float(sys.argv[1])
    owner = g.claim_owner()
    name = g.new_database_name(owner, "iso")
    with psycopg.connect(admin, autocommit=True) as c:
        c.execute(f'create database "{{name}}"')
    print(f"OWNER {{owner}} DB {{name}}", flush=True)
    time.sleep(hold)
    dropped = g.drop_owned_databases(admin, owner)
    print(f"DROPPED {{dropped}}", flush=True)
    """
).format(tests=str(TESTS_DIR))


def _run(hold: str, env: dict) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", SCRIPT, hold],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _exists(name: str) -> bool:
    import psycopg

    with psycopg.connect(ADMIN, autocommit=True) as c:
        return c.execute("select 1 from pg_database where datname = %s", (name,)).fetchone() is not None


@pytest.mark.skipif(not ADMIN, reason="needs AIGOV_TEST_PG_ADMIN_URL")
def test_two_concurrent_runs_with_the_same_inherited_owner_do_not_delete_each_other(tmp_path):
    pg_guard.check_admin_url(ADMIN)
    inherited = "iso" + os.urandom(3).hex()  # a valid owner (6-16 lowercase alphanumeric), identical for both runs
    env = {**os.environ, "AIGOV_TEST_OWNER_ID": inherited, "AIGOV_TEST_PG_ADMIN_URL": ADMIN, "LC_ALL": "C"}

    first = _run("6", env)
    try:
        # Wait until the first run has created its database and claimed its owner.
        first_line = first.stdout.readline()
        if not first_line.startswith("OWNER "):
            # The child failed before it claimed an owner. Show its whole output, its exit status, and its process id, not one line.
            first.wait(timeout=60)
            rest = first.stdout.read()
            raise AssertionError(
                f"first child exited before claiming an owner: pid={first.pid} rc={first.returncode} "
                f"inherited={inherited} env_owner={env.get('AIGOV_TEST_OWNER_ID')!r}\n{first_line}{rest}"
            )
        first_owner = first_line.split()[1]
        first_db = first_line.split()[3]
        assert first_owner == inherited, "the first run takes the inherited owner while it is free"

        second = _run("0", env)
        second_out, _ = second.communicate(timeout=120)
        assert second.returncode == 0, f"second child rc={second.returncode} pid={second.pid}\n{second_out}"
        second_line = next(line for line in second_out.splitlines() if line.startswith("OWNER "))
        second_owner = second_line.split()[1]
        assert second_owner != first_owner, "the second run must not reuse an owner the first run holds"

        # The second run has finished its cleanup. The first run's database must still exist.
        assert _exists(first_db), "the second run deleted a database owned by the first run"
    finally:
        first_out, _ = first.communicate(timeout=120)
    assert "DROPPED" in first_out and first_db in first_out, first_out
    assert not _exists(first_db), "the first run did not clean up its own database"
