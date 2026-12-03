"""Safety rules for the PostgreSQL test infrastructure.

Every database a test run creates has the name `aigov_test_<owner>_<tag>_<random>`, where `<owner>` identifies the run. Cleanup
drops only databases whose names carry this run's owner prefix, after success or failure. Nothing else on the server is ever
dropped, including databases from other runs or other sessions.

The admin URL must be a local server (127.0.0.1, localhost, or ::1) that names the maintenance database `postgres`. A URL that
contains a marker of a staging, production, or hosted environment is refused, even when it is local.
"""

from __future__ import annotations

import os
import re
import uuid
from urllib.parse import urlsplit

PREFIX = "aigov_test_"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
FORBIDDEN_MARKERS = ("staging", "prod", "production", "railway", "supabase", "neon.tech", "rds.amazonaws", "azure", "googleapis")
OWNER_RE = re.compile(r"^[a-z0-9]{6,16}$")
NAME_RE = re.compile(r"^aigov_test_([a-z0-9]{6,16})_[a-z0-9_]{1,24}_[0-9a-f]{8}$")


class UnsafeTarget(Exception):
    """The admin URL or a database name is not one the test infrastructure may use."""


def check_admin_url(url: str) -> None:
    if not url:
        raise UnsafeTarget("AIGOV_TEST_PG_ADMIN_URL is not set")
    parts = urlsplit(url)
    if parts.scheme not in ("postgresql", "postgres"):
        raise UnsafeTarget(f"not a PostgreSQL URL: scheme {parts.scheme!r}")
    lowered = url.lower()
    for marker in FORBIDDEN_MARKERS:
        if marker in lowered:
            raise UnsafeTarget(f"refusing the admin URL: it contains {marker!r}, which marks a non-test environment")
    if (parts.hostname or "") not in LOCAL_HOSTS:
        raise UnsafeTarget(f"refusing a non-local admin host {parts.hostname!r}")
    database = (parts.path or "/").lstrip("/")
    if database != "postgres":
        raise UnsafeTarget(f"the admin URL must name the maintenance database 'postgres', not {database!r}")


_CLAIMED: dict = {}


def _owner_lock_path(owner: str) -> str:
    import tempfile

    return os.path.join(tempfile.gettempdir(), f"aigov-test-owner-{owner}.lock")


def claim_owner() -> str:
    """Claim this process's owner identifier. Idempotent within a process.

    A fresh identifier is generated for every independent test invocation. An identifier inherited from the environment is reused only
    if no other live process holds its lock, so two runs cannot share one owner and delete each other's databases. The claim is an
    exclusive file lock held until the process exits."""
    import fcntl

    if "owner" in _CLAIMED:
        return _CLAIMED["owner"]
    candidates = []
    inherited = os.environ.get("AIGOV_TEST_OWNER_ID", "")
    if inherited:
        if not OWNER_RE.match(inherited):
            raise UnsafeTarget(f"AIGOV_TEST_OWNER_ID must match {OWNER_RE.pattern}")
        candidates.append(inherited)
    for _ in range(8):
        candidates.append(uuid.uuid4().hex[:10])
    for owner in candidates:
        handle = open(_owner_lock_path(owner), "w")  # noqa: SIM115 - held for the process lifetime
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            continue
        _CLAIMED["owner"] = owner
        _CLAIMED["handle"] = handle
        os.environ["AIGOV_TEST_OWNER_ID"] = owner
        return owner
    raise UnsafeTarget("could not claim a test owner identifier")


def owner_is_held(owner: str) -> bool:
    """True when another live process holds this owner's lock."""
    import fcntl

    path = _owner_lock_path(owner)
    if not os.path.exists(path):
        return False
    with open(path, "w") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    return False


def owner_id() -> str:
    """The owner this process claimed (generated, or inherited when no other live run holds it)."""
    return claim_owner()


def owned_prefix(owner: str) -> str:
    if not OWNER_RE.match(owner):
        raise UnsafeTarget(f"invalid owner id {owner!r}")
    return f"{PREFIX}{owner}_"


def new_database_name(owner: str, tag: str) -> str:
    if not re.fullmatch(r"[a-z0-9_]{1,24}", tag):
        raise UnsafeTarget(f"invalid database tag {tag!r}")
    name = f"{owned_prefix(owner)}{tag}_{uuid.uuid4().hex[:8]}"
    if not NAME_RE.match(name) or len(name) > 63:
        raise UnsafeTarget(f"generated database name is not allowed: {name!r}")
    return name


def is_owned(name: str, owner: str) -> bool:
    match = NAME_RE.match(name)
    return bool(match) and match.group(1) == owner


def with_database(admin_url: str, name: str) -> str:
    parts = urlsplit(admin_url)
    return parts._replace(path=f"/{name}").geturl()


def drop_owned_databases(admin_url: str, owner: str) -> list[str]:
    """Drop the databases this owner created, and only those. Returns the names dropped.

    Only the process that holds the owner's lock may drop them, so a second run cannot remove the first run's databases."""
    import psycopg

    check_admin_url(admin_url)
    if _CLAIMED.get("owner") != owner:
        raise UnsafeTarget(f"refusing to drop databases of owner {owner!r}: this process does not hold its lock")
    prefix = owned_prefix(owner)
    dropped: list[str] = []
    with psycopg.connect(admin_url, autocommit=True) as admin:
        names = [r[0] for r in admin.execute("select datname from pg_database where datname like %s", (prefix + "%",)).fetchall()]
        for name in names:
            if not is_owned(name, owner):
                continue
            admin.execute(f'drop database if exists "{name}" with (force)')
            dropped.append(name)
    return dropped
