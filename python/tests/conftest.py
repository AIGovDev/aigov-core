from __future__ import annotations

import sys
from pathlib import Path


def pytest_configure() -> None:
    """
    Ensure tests import the in-repo Python package, not an installed PyPI build.

    This keeps `python -m pytest -q` deterministic when a different `aigov-py` version is
    installed globally in the active interpreter environment.
    """
    repo_root = Path(__file__).resolve().parents[2]
    python_root = repo_root / "python"
    sys.path.insert(0, str(python_root))


def pytest_configure(config) -> None:  # noqa: F811  (extends the configuration above)
    """Every run has an owner. Databases it creates carry the owner's name, and only those are cleaned up."""
    import os

    import pg_guard

    os.environ.setdefault("AIGOV_TEST_OWNER_ID", pg_guard.owner_id())


def pytest_sessionfinish(session, exitstatus) -> None:
    """Drop the databases this run created, after success or failure. Other databases on the server are never touched."""
    import os

    admin = os.environ.get("AIGOV_TEST_PG_ADMIN_URL", "")
    if not admin:
        return
    import pg_guard

    try:
        dropped = pg_guard.drop_owned_databases(admin, pg_guard.owner_id())
    except pg_guard.UnsafeTarget as exc:
        print(f"test cleanup skipped: {exc}")
        return
    if dropped:
        print(f"test cleanup: dropped {len(dropped)} database(s) owned by this run")
