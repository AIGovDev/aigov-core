"""Rehearse an isolated historical Core metadata bridge. Never point at production."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import psycopg
from psycopg import sql

OLD = "15472594da57da715785c1e812a1716d0b512829"
NEW = "0f3ed34cda21f2084b56ab846a5b38d54cbaf74a"
SOURCE_DB = "aigov_bridge_legacy"
TARGET_DB = "aigov_bridge_candidate"
TABLES = {
    "0001_core_api_key_usage.sql": (
        "aigov_api_key_usage",
        ("key_hash", "request_count", "evidence_ingest_count",
         "compliance_summary_read_count", "updated_at"),
    ),
    "0002_core_issued_api_keys.sql": (
        "aigov_issued_api_keys",
        ("id", "ledger_tenant_id", "team_id", "key_hash", "key_prefix", "label",
         "created_by", "created_at", "revoked_at", "revealed_at"),
    ),
}
MAX_RECORDS_PER_TABLE = 100


class NotSupported(Exception):
    """Expected, safe refusal; messages contain no row values or credentials."""


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL, timeout=15
    )


def pinned_schema(repo, commit, count):
    if git(repo, "rev-parse", "HEAD").decode().strip() != commit:
        raise NotSupported("checkout revision not supported")
    names = git(repo, "ls-tree", "--name-only", f"{commit}:rust/migrations").decode().splitlines()
    files = {k: git(repo, "show", f"{commit}:rust/migrations/{k}") for k in names if k.endswith(".sql")}
    if len(files) != count:
        raise NotSupported("unexpected pinned migration set")
    sums = {
        int(k.split("_", 1)[0]): hashlib.sha384(contents).hexdigest()
        for k, contents in files.items()
    }
    return files, sums


def rows_for_migrations(conn):
    records = conn.execute(
        "SELECT version, success, encode(checksum, 'hex') FROM public._sqlx_migrations"
    ).fetchall()
    if any(not ok for _, ok, _ in records):
        raise NotSupported("database contains an unsuccessful migration")
    return {v: checksum for v, _, checksum in records}


def schema_for(conn, table):
    return conn.execute(
        """SELECT column_name, data_type, is_nullable
        FROM information_schema.columns WHERE table_schema='public' AND table_name=%s
        ORDER BY ordinal_position""", (table,),
    ).fetchall()


def metadata(conn, table, columns):
    query = sql.SQL("SELECT {} FROM public.{} ORDER BY {} LIMIT {}").format(
        sql.SQL(", ").join(map(sql.Identifier, columns)),
        sql.Identifier(table), sql.Identifier(columns[0]), sql.Literal(MAX_RECORDS_PER_TABLE + 1),
    )
    result = conn.execute(query).fetchall()
    if len(result) > MAX_RECORDS_PER_TABLE:
        raise NotSupported("source or destination exceeds synthetic rehearsal ceiling")
    return result


def connection(port, name):
    return psycopg.connect(
        host="127.0.0.1", hostaddr="127.0.0.1", port=port, dbname=name, sslmode="disable", connect_timeout=3,
        # Standard libpq PGUSER/PGPASSFILE or ephemeral PGPASSWORD supply credentials.
        options="-c statement_timeout=5000 -c lock_timeout=1500 -c search_path=pg_catalog,public",
    )


def bridge(args):
    legacy_files, legacy_sums = pinned_schema(args.legacy_repo, OLD, 2)
    _, current_sums = pinned_schema(args.staging_repo, NEW, 11)
    mapping = []
    for path, (destination, columns) in TABLES.items():
        # Read the historical names from the exact published SQL, not from caller input.
        rows = re.findall(rb"create table if not exists public\.([a-z][a-z0-9_]+)\s*\(",
                          legacy_files[path], flags=re.IGNORECASE)
        if len(rows) != 1:
            raise NotSupported("unexpected pinned historical table")
        mapping.append((rows[0].decode("ascii"), destination, columns))

    with connection(args.port, SOURCE_DB) as source, connection(args.port, TARGET_DB) as target:
        source.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        if args.commit_disposable:
            target.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        else:
            target.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        if rows_for_migrations(source) != legacy_sums:
            raise NotSupported("source is not the supported two-migration lineage")
        if rows_for_migrations(target) != current_sums:
            raise NotSupported("target is not a native initialized eleven-migration database")
        old_tables = {r[0] for r in source.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
        ).fetchall()}
        if old_tables != {"_sqlx_migrations", *(old for old, _, _ in mapping)}:
            raise NotSupported("source has extra or missing tables; no complete export claimed")
        if args.commit_disposable:
            for _, new, _ in mapping:
                target.execute(sql.SQL("LOCK TABLE public.{} IN EXCLUSIVE MODE").format(
                    sql.Identifier(new)))
        pending = []
        states = {}
        for old, new, columns in mapping:
            desc = schema_for(source, old)
            if tuple(r[0] for r in desc) != columns or desc != schema_for(target, new):
                raise NotSupported("source and target columns do not match the pinned schema")
            original, destination = metadata(source, old, columns), metadata(target, new, columns)
            if destination and original != destination:
                raise NotSupported("destination contains conflicting metadata; transaction rolled back")
            pending.append((new, columns, original, bool(destination)))
            states[new] = len(original)
        if any(present for _, _, _, present in pending) and any(
            original and not present for _, _, original, present in pending
        ):
            raise NotSupported("destination contains a partial previous import")
        if args.commit_disposable:
            copied = False
            for new, columns, original, present in pending:
                if original and not present:
                    stream = sql.SQL("COPY public.{} ({}) FROM STDIN").format(
                        sql.Identifier(new), sql.SQL(", ").join(map(sql.Identifier, columns))
                    )
                    with target.cursor().copy(stream) as copy:
                        for row in original:
                            copy.write_row(row)
                    copied = True
                if metadata(target, new, columns) != original:
                    raise NotSupported("metadata comparison failed; transaction rolled back")
            if rows_for_migrations(source) != legacy_sums or rows_for_migrations(target) != current_sums:
                raise NotSupported("migration provenance changed; transaction rolled back")
            status = "COPIED_TO_DISPOSABLE_DB" if copied else "ALREADY_EQUAL"
        else:
            status = "DRY_RUN_SUPPORTED"
    return {"status": status, "row_counts": states,
            "source_migration_count": len(legacy_sums), "target_migration_count": len(current_sums)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True, help="Local scratch PostgreSQL port")
    parser.add_argument("--legacy-repo", type=Path, required=True, help="Exact supported tag checkout")
    parser.add_argument("--staging-repo", type=Path, required=True, help="Exact target source checkout")
    parser.add_argument("--commit-disposable", action="store_true", help="Write only to named scratch target")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("use a high, local scratch PostgreSQL port")
    try:
        print(json.dumps(bridge(args), sort_keys=True))
    except NotSupported as error:
        print(json.dumps({"status": "BRIDGE_REFUSED", "reason": str(error)}), file=sys.stderr)
        return 2
    except (OSError, ValueError, psycopg.Error, subprocess.SubprocessError) as error:
        # Never print DB error details, SQL values, raw keys, or credentials.
        print(json.dumps({"status": "BRIDGE_REFUSED", "error_type": type(error).__name__}),
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
