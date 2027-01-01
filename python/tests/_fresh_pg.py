"""A fresh disposable PostgreSQL database for one Core start that anchors its trust manifest (see _hybrid_core_env).

Needs AIGOV_TEST_PG_ADMIN_URL, a local test server that pg_guard accepts. The database is created for the run and dropped afterwards.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urlsplit, urlunsplit

ADMIN_URL = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")


def database_url(name: str) -> str:
    parts = urlsplit(ADMIN_URL)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


@contextmanager
def fresh_database(tag: str) -> Iterator[str]:
    """Yield a URL for a new empty database. Skips the test when no admin server is configured."""
    import pytest

    if not ADMIN_URL:
        pytest.skip("needs AIGOV_TEST_PG_ADMIN_URL: Core anchors its trust manifest in PostgreSQL")
    import psycopg

    import pg_guard

    pg_guard.check_admin_url(ADMIN_URL)
    name = pg_guard.new_database_name(pg_guard.owner_id(), tag)
    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(f'create database "{name}"')
    try:
        yield database_url(name)
    finally:
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(f'drop database if exists "{name}" with (force)')
