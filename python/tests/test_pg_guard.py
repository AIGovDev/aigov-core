"""Regression tests for the PostgreSQL test-infrastructure safeguards (no database needed)."""

import pytest

import pg_guard as g


@pytest.mark.parametrize("url", [
    "",
    "mysql://root@127.0.0.1/postgres",
    "postgresql://u:p@10.0.0.5:5432/postgres",
    "postgresql://u:p@db.example.com:5432/postgres",
    "postgresql://u:p@127.0.0.1:5432/aigov_staging",
    "postgresql://u:p@127.0.0.1:5432/app",
    "postgresql://u:p@127.0.0.1:5432/postgres?host=staging-db",
    "postgresql://u:p@prod-db.internal:5432/postgres",
])
def test_unsafe_admin_urls_are_refused(url):
    with pytest.raises(g.UnsafeTarget):
        g.check_admin_url(url)


def test_a_local_admin_url_on_the_maintenance_database_is_accepted():
    g.check_admin_url("postgresql://postgres:postgres@127.0.0.1:54609/postgres")
    g.check_admin_url("postgresql://postgres@localhost:5432/postgres")


def test_database_names_are_owned_and_tagged():
    name = g.new_database_name("ab12cd34", "bench")
    assert name.startswith("aigov_test_ab12cd34_bench_") and g.is_owned(name, "ab12cd34")
    assert not g.is_owned(name, "zz99zz99")


def test_names_outside_the_pattern_are_refused():
    with pytest.raises(g.UnsafeTarget):
        g.new_database_name("ab12cd34", "bad-tag!")


@pytest.mark.parametrize("name", [
    "aigov_anchor_12228018eb972a174539e0",
    "aigov_staging",
    "postgres",
    "aigov_test_ab12cd34",
    "aigov_test_ab12cd34_x_zz",
])
def test_legacy_or_foreign_names_are_never_owned(name):
    assert not g.is_owned(name, "ab12cd34")


def test_owner_ids_are_validated(monkeypatch):
    # Each case starts with no claim in this process.
    monkeypatch.setattr(g, "_CLAIMED", {})
    monkeypatch.setenv("AIGOV_TEST_OWNER_ID", "Not Valid")
    with pytest.raises(g.UnsafeTarget):
        g.claim_owner()
    monkeypatch.setattr(g, "_CLAIMED", {})
    monkeypatch.setenv("AIGOV_TEST_OWNER_ID", "run20261129")
    assert g.claim_owner() == "run20261129"
    monkeypatch.setattr(g, "_CLAIMED", {})


def test_an_inherited_owner_held_by_a_live_run_is_not_reused(monkeypatch):
    monkeypatch.setattr(g, "_CLAIMED", {})
    monkeypatch.setenv("AIGOV_TEST_OWNER_ID", "heldtest01")
    import fcntl

    blocker = open(g._owner_lock_path("heldtest01"), "w")  # noqa: SIM115
    fcntl.flock(blocker.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        assert g.claim_owner() != "heldtest01"
    finally:
        blocker.close()
        monkeypatch.setattr(g, "_CLAIMED", {})


def test_the_database_url_is_built_on_the_same_server():
    url = g.with_database("postgresql://u:p@127.0.0.1:5432/postgres", "aigov_test_ab12cd34_x_00000000")
    assert url == "postgresql://u:p@127.0.0.1:5432/aigov_test_ab12cd34_x_00000000"


def test_cleanup_never_drops_a_database_outside_the_owner_prefix():
    # The cleanup refuses an invalid owner before it touches the server, so a mistaken owner cannot widen the match.
    with pytest.raises(g.UnsafeTarget):
        g.drop_owned_databases("postgresql://u:p@127.0.0.1:5432/postgres", "../../")
