"""Independent monotonic anchor for the trusted key registry (PostgreSQL).

The anchor records, for one registry, the sequence number and head hash of the last event that was committed. It lives in
the PostgreSQL database that Core already uses (table ``key_registry_anchor``, created by migration
``0004_key_registry_anchor``), outside the registry's files. A writer of the log cannot change it by editing those files.
Readers require the log to match the anchor exactly. Anything else fails closed.

Writers take a row lock (``SELECT ... FOR UPDATE``) for the whole append-and-commit, so writers on different hosts serialize.
This module contains no schema statements: the table is created by the migration, and a missing table is refused.

Write protocol (see ``KeyRegistry._submit``): take the anchor's exclusive transaction, verify the log against the anchor,
append the event (fsync), compare-and-swap the anchor to the new head, commit. A crash between the append and the commit
rolls the transaction back and leaves the log one event ahead of the anchor. Readers refuse that state
(``anchor_log_ahead``) until ``reconcile`` verifies the extra event and anchors it.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

GENESIS = "GENESIS"
TRUST_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

def _from_row(row: Any) -> AnchorState | None:
    if not row:
        return None
    digest = None if row[3] is None else str(row[3])
    return AnchorState(int(row[0]), str(row[1]), int(row[2]), digest)


class AnchorError(Exception):
    """The anchor could not be read or written. Callers treat this as a refusal."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class AnchorState:
    """The anchored registry head and the anchored trust file.

    ``trust_version`` and ``trust_digest`` bind the trust file (roots and retirement cutoffs) to the authenticated log: the
    digest is set only by a root-signed ``trust_anchor`` event. A legacy anchor has version 0 and no digest; it is accepted
    until the owner anchors the trust file (see ``check_anchor`` in ``keys.py``).
    """

    seq: int
    head_hash: str
    trust_version: int = 0
    trust_digest: str | None = None


def check_trust_transition(expected: AnchorState, new: AnchorState) -> None:
    """The trust fields of an anchor only move forward. Anything else is refused before the row is written.

    A write that carries no trust change must repeat the expected trust fields. Silently dropping them would roll the trust
    file back to the legacy state, so a lower version, or a different digest at the same version, is refused.
    """
    if new.trust_digest is not None and not TRUST_DIGEST_RE.match(new.trust_digest):
        raise AnchorError("trust_digest_invalid", "a trust digest is 64 lowercase hex characters")
    if new.trust_version < expected.trust_version:
        raise AnchorError("trust_rollback", f"trust version {new.trust_version} is below the anchored {expected.trust_version}")
    if new.trust_version == expected.trust_version and new.trust_digest != expected.trust_digest:
        raise AnchorError("trust_substitution", "the trust digest changed without a new trust version")
    if new.trust_version > expected.trust_version and new.trust_digest is None:
        raise AnchorError("trust_digest_missing", "a new trust version must carry its digest")


class _Tx:
    """A transaction on the anchor row. ``set`` is a compare-and-swap against the state the caller read."""

    def __init__(self, conn: Any, registry_id: str, placeholder: str) -> None:
        self._conn = conn
        self._id = registry_id
        self._ph = placeholder

    def current(self) -> AnchorState | None:
        cur = self._conn.cursor()
        cur.execute(
            f"SELECT seq, head_hash, trust_version, trust_digest FROM key_registry_anchor WHERE registry_id = {self._ph} "
            + ("FOR UPDATE" if self._ph == "%s" else ""),
            (self._id,),
        )
        row = cur.fetchone()
        return _from_row(row)

    def set(self, new: AnchorState, *, expected: AnchorState | None) -> None:
        cur = self._conn.cursor()
        if expected is None:
            raise AnchorError("anchor_missing", "the anchor must be initialized before it is advanced")
        check_trust_transition(expected, new)
        cur.execute(
            f"UPDATE key_registry_anchor SET seq = {self._ph}, head_hash = {self._ph}, "
            f"trust_version = {self._ph}, trust_digest = {self._ph} "
            f"WHERE registry_id = {self._ph} AND seq = {self._ph} AND head_hash = {self._ph} "
            f"AND trust_version = {self._ph} AND trust_digest IS NOT DISTINCT FROM {self._ph}",
            (new.seq, new.head_hash, new.trust_version, new.trust_digest, self._id,
             expected.seq, expected.head_hash, expected.trust_version, expected.trust_digest),
        )
        if cur.rowcount != 1:
            raise AnchorError("anchor_conflict", "the anchor moved since it was read; nothing was committed")


class PostgresAnchor:
    """The production anchor. ``url`` is a PostgreSQL URL; the registry id scopes the row."""

    def __init__(self, url: str, registry_id: str) -> None:
        if not url:
            raise AnchorError("anchor_not_configured", "a PostgreSQL URL is required for the registry anchor")
        self._url = url
        self._id = registry_id

    def _connect(self) -> Any:
        try:
            import psycopg  # optional extra: runs-postgres
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise AnchorError("anchor_unavailable", "psycopg is not installed") from exc
        try:
            return psycopg.connect(self._url, autocommit=False)
        except Exception as exc:
            raise AnchorError("anchor_unavailable", type(exc).__name__) from exc

    def current(self) -> AnchorState | None:
        conn = self._connect()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT seq, head_hash, trust_version, trust_digest FROM key_registry_anchor WHERE registry_id = %s",
                    (self._id,),
                )
                row = cur.fetchone()
            conn.commit()
            return _from_row(row)
        finally:
            conn.close()

    def init(self) -> None:
        """Create the anchor row at genesis. Refused if the row already exists or the table is missing (migration)."""
        conn = self._connect()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO key_registry_anchor (registry_id, seq, head_hash) VALUES (%s, 0, %s) "
                    "ON CONFLICT (registry_id) DO NOTHING",
                    (self._id, GENESIS),
                )
                if cur.rowcount != 1:
                    raise AnchorError("anchor_exists", "the anchor is already initialized")
            conn.commit()
        except AnchorError:
            conn.rollback()
            raise
        except Exception as exc:
            conn.rollback()
            if type(exc).__name__ == "UndefinedTable":
                raise AnchorError("anchor_table_missing", "apply migration 0004_key_registry_anchor first") from exc
            raise AnchorError("anchor_unavailable", type(exc).__name__) from exc
        finally:
            conn.close()

    @contextlib.contextmanager
    def exclusive(self) -> Iterator[_Tx]:
        conn = self._connect()
        try:
            yield _Tx(conn, self._id, "%s")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
