"""Fenced execution at the external target boundary.

The Core and the executor can be correct and a stale authority can still cause a write, unless the target that performs the consequential
mutation refuses stale epochs itself. This module is the reference target for that. Its guarantees depend on the target being a PostgreSQL
database that this module controls:

- The target stores the highest fencing epoch it has accepted for each resource (``fenced_resource_epochs``). A new authority presents its
  epoch first (``advance_epoch``); the target then refuses every write carrying a lower epoch.
- The epoch check, the single-use check, and the mutation run in ONE transaction, after a row lock on the resource. A stale write cannot
  land between the check and the mutation, because the check is part of the same atomic step. This is the enforcement point: the storage,
  not the executor's earlier read.
- Single use: the authorization id is recorded in the same transaction as the mutation. A replay of the same authorization returns the
  recorded outcome and applies nothing again. The same id with a different payload is refused.
- The fencing epoch is required and must be a positive integer. An unfenced request is refused.

Targets that cannot do this (an arbitrary third-party API with no conditional write keyed by epoch) declare ``atomic_fencing = False``.
``execute`` refuses them in strict mode. Nothing here claims that an arbitrary external system is fenced.
"""

from __future__ import annotations

import json
from dataclasses import dataclass


class StaleEpoch(RuntimeError):
    """The request carries an epoch lower than the one the target has accepted. Nothing was written."""


class Unfenced(RuntimeError):
    """The request carries no usable fencing epoch, or the target cannot enforce epochs atomically. Nothing was written."""


class TargetUnavailable(RuntimeError):
    """The target could not be reached, or the transaction did not complete. The outcome is unknown; the caller retries with the same
    authorization id, which is idempotent (see ``apply_mutation``)."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS fenced_resource_epochs (
    resource text PRIMARY KEY,
    max_epoch bigint NOT NULL CHECK (max_epoch >= 0)
);
CREATE TABLE IF NOT EXISTS fenced_mutations (
    authorization_id text PRIMARY KEY,
    resource text NOT NULL,
    epoch bigint NOT NULL,
    payload_sha256 text NOT NULL,
    request_sha256 text,
    outcome jsonb NOT NULL
);
ALTER TABLE fenced_mutations ADD COLUMN IF NOT EXISTS request_sha256 text;
CREATE TABLE IF NOT EXISTS fenced_resource_state (
    resource text NOT NULL,
    key text NOT NULL,
    value text NOT NULL,
    epoch bigint NOT NULL,
    PRIMARY KEY (resource, key)
);
"""


@dataclass(frozen=True)
class Capability:
    atomic_fencing: bool
    name: str


POSTGRES_FENCED = Capability(atomic_fencing=True, name="postgres-fenced-reference")
UNFENCED_HTTP = Capability(atomic_fencing=False, name="http-api-without-conditional-epoch-write")


class FencedTarget:
    capability = POSTGRES_FENCED

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def _connect(self):
        import psycopg

        return psycopg.connect(self.dsn, autocommit=False)

    def install(self) -> None:
        with self._connect() as conn:
            conn.execute(SCHEMA)
            conn.commit()

    def advance_epoch(self, resource: str, epoch: int) -> int:
        """Accept a new authority's epoch for a resource. Monotonic: a lower epoch never replaces a higher one. Returns the stored epoch."""
        if not isinstance(epoch, int) or epoch <= 0:
            raise Unfenced("an epoch must be a positive integer")
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO fenced_resource_epochs (resource, max_epoch) VALUES (%s, %s) ON CONFLICT (resource) DO NOTHING",
                    (resource, epoch),
                )
                row = conn.execute(
                    "SELECT max_epoch FROM fenced_resource_epochs WHERE resource = %s FOR UPDATE", (resource,)
                ).fetchone()
                stored = int(row[0])
                if epoch > stored:
                    conn.execute("UPDATE fenced_resource_epochs SET max_epoch = %s WHERE resource = %s", (epoch, resource))
                    stored = epoch
                conn.commit()
                return stored
        except Exception as exc:  # network, timeout, or server failure: the advance may or may not have happened
            raise TargetUnavailable(f"advance_epoch({resource!r}, {epoch}) did not complete: {exc}") from exc

    def apply_mutation(self, resource: str, authorization_id: str, epoch: int, key: str, value: str, payload: dict) -> dict:
        """Apply one consequential mutation, atomically with its epoch check and its single-use record.

        Returns {"applied": bool, "replayed": bool, "epoch": int}. A replay of the same authorization returns the recorded outcome with
        replayed=True and changes nothing. Raises StaleEpoch when the epoch is lower than the accepted epoch. Raises TargetUnavailable when
        the outcome is unknown; the caller may retry with the same authorization_id."""
        if not isinstance(epoch, int) or epoch <= 0:
            raise Unfenced("the request carries no usable fencing epoch")
        # Bind the authorization to the complete target operation. Hashing only the caller-supplied payload would let
        # the same authorization id be replayed with a different key/value/resource under the same payload.
        digest = _request_digest(resource, authorization_id, epoch, key, value, payload)
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO fenced_resource_epochs (resource, max_epoch) VALUES (%s, 0) ON CONFLICT (resource) DO NOTHING",
                    (resource,),
                )
                # The row lock serializes every write to this resource, and fixes the accepted epoch for this transaction.
                accepted = int(
                    conn.execute(
                        "SELECT max_epoch FROM fenced_resource_epochs WHERE resource = %s FOR UPDATE", (resource,)
                    ).fetchone()[0]
                )
                prior = conn.execute(
                    "SELECT resource, epoch, request_sha256, outcome FROM fenced_mutations WHERE authorization_id = %s",
                    (authorization_id,),
                ).fetchone()
                if epoch < accepted:
                    conn.rollback()
                    raise StaleEpoch(f"epoch {epoch} is lower than the accepted epoch {accepted} for {resource!r}; nothing written")
                if prior is not None:
                    conn.rollback()
                    # Rows written before request binding was introduced are not safe to replay because their exact target
                    # arguments cannot be reconstructed. Refuse them rather than silently granting a weaker idempotency check.
                    if prior[2] is None or prior[0] != resource or int(prior[1]) != epoch or prior[2] != digest:
                        raise Unfenced("this authorization id was used with a different or unverifiable request")
                    recorded = json.loads(prior[3]) if isinstance(prior[3], str) else prior[3]
                    return {**recorded, "replayed": True}
                if epoch > accepted:
                    # A newer authority that was not advanced first: accept only by advancing, in this same transaction.
                    conn.execute("UPDATE fenced_resource_epochs SET max_epoch = %s WHERE resource = %s", (epoch, resource))
                conn.execute(
                    "INSERT INTO fenced_resource_state (resource, key, value, epoch) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (resource, key) DO UPDATE SET value = EXCLUDED.value, epoch = EXCLUDED.epoch",
                    (resource, key, value, epoch),
                )
                outcome = {"applied": True, "epoch": epoch}
                conn.execute(
                    "INSERT INTO fenced_mutations "
                    "(authorization_id, resource, epoch, payload_sha256, request_sha256, outcome) "
                    "VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                    (authorization_id, resource, epoch, digest, digest, json.dumps(outcome)),
                )
                conn.commit()
                return {**outcome, "replayed": False}
        except (StaleEpoch, Unfenced):
            raise
        except Exception as exc:
            raise TargetUnavailable(f"apply_mutation({authorization_id!r}) outcome unknown: {exc}") from exc

    def read(self, resource: str, key: str) -> tuple[str, int] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT value, epoch FROM fenced_resource_state WHERE resource = %s AND key = %s", (resource, key)).fetchone()
            return None if row is None else (row[0], int(row[1]))


def _digest(payload: dict) -> str:
    import hashlib

    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _request_digest(resource: str, authorization_id: str, epoch: int, key: str, value: str, payload: dict) -> str:
    """Bind idempotency to every value that can change the target effect or its fencing scope."""
    return _digest(
        {
            "resource": resource,
            "authorization_id": authorization_id,
            "epoch": epoch,
            "key": key,
            "value": value,
            "payload": payload,
        }
    )


def execute(target, *, resource: str, authorization_id: str, epoch: int | None, key: str, value: str, payload: dict,
            strict: bool = True) -> dict:
    """The executor's call into a target. In strict mode, a target that cannot enforce epochs atomically is refused outright."""
    if strict and not getattr(target.capability, "atomic_fencing", False):
        raise Unfenced(f"target {target.capability.name!r} cannot enforce fencing epochs atomically; refused in strict mode")
    if epoch is None:
        raise Unfenced("no fencing epoch on the authorization")
    return target.apply_mutation(resource, authorization_id, epoch, key, value, payload)
