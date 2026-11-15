from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Mapping, Protocol

from accessguard.store import utc_iso

GENESIS_HASH = "0" * 64
HASH_FIELDS = (
    "event_id",
    "request_id",
    "work_order_id",
    "proposal_id",
    "decision",
    "reason_code",
    "employee",
    "project",
    "action",
    "proposed_role",
    "approved_role",
    "before_role",
    "after_role",
    "actor",
    "session_hash",
    "created_at",
    "metadata_json",
    "prev_hash",
)


class AuditIntegrityError(RuntimeError):
    """Raised when an audit chain cannot be extended safely."""


class ReadableStore(Protocol):
    def read(self): ...


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    checked_events: int
    broken_event_id: str | None = None
    error: str | None = None
    head_hash: str = GENESIS_HASH

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _canonical_payload(values: Mapping[str, object]) -> bytes:
    payload = {name: values.get(name) for name in HASH_FIELDS}
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _event_hash(values: Mapping[str, object]) -> str:
    return hashlib.sha256(_canonical_payload(values)).hexdigest()


def append_event(
    connection: sqlite3.Connection,
    *,
    decision: str,
    reason_code: str,
    actor: str,
    request_id: str | None = None,
    work_order_id: str | None = None,
    proposal_id: str | None = None,
    employee: str | None = None,
    project: str | None = None,
    action: str | None = None,
    proposed_role: str | None = None,
    approved_role: str | None = None,
    before_role: str | None = None,
    after_role: str | None = None,
    session_hash: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    created_at: datetime | str | None = None,
    event_id: str | None = None,
) -> dict[str, object]:
    """Append an event using the caller's transaction.

    The caller must already hold a write transaction. This lets the broker
    change a permission, consume an approval token, and append the audit event
    atomically.
    """

    row = connection.execute(
        "SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(row["event_hash"] if hasattr(row, "keys") else row[0]) if row else GENESIS_HASH
    if len(prev_hash) != 64:
        raise AuditIntegrityError("The current audit head is malformed.")

    timestamp = (
        created_at
        if isinstance(created_at, str)
        else utc_iso(created_at)
    )
    values: dict[str, object] = {
        "event_id": event_id or f"evt-{uuid.uuid4().hex}",
        "request_id": request_id,
        "work_order_id": work_order_id,
        "proposal_id": proposal_id,
        "decision": decision,
        "reason_code": reason_code,
        "employee": employee,
        "project": project,
        "action": action,
        "proposed_role": proposed_role,
        "approved_role": approved_role,
        "before_role": before_role,
        "after_role": after_role,
        "actor": actor,
        "session_hash": session_hash,
        "created_at": timestamp,
        "metadata_json": json.dumps(
            dict(metadata or {}),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ),
        "prev_hash": prev_hash,
    }
    values["event_hash"] = _event_hash(values)

    columns = (*HASH_FIELDS, "event_hash")
    connection.execute(
        f"INSERT INTO audit_events ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' for _ in columns)})",
        tuple(values[name] for name in columns),
    )
    return values


def _verify_connection(connection: sqlite3.Connection) -> ChainVerification:
    rows = connection.execute(
        "SELECT * FROM audit_events ORDER BY rowid"
    ).fetchall()
    expected_prev = GENESIS_HASH
    checked = 0
    for row in rows:
        values = dict(row) if hasattr(row, "keys") else {
            name: row[index] for index, name in enumerate((*HASH_FIELDS, "event_hash"))
        }
        event_id = str(values.get("event_id"))
        if values.get("prev_hash") != expected_prev:
            return ChainVerification(
                valid=False,
                checked_events=checked,
                broken_event_id=event_id,
                error="prev_hash does not match the preceding event",
                head_hash=expected_prev,
            )
        expected_hash = _event_hash(values)
        if values.get("event_hash") != expected_hash:
            return ChainVerification(
                valid=False,
                checked_events=checked,
                broken_event_id=event_id,
                error="event payload hash does not match",
                head_hash=expected_prev,
            )
        expected_prev = expected_hash
        checked += 1
    return ChainVerification(
        valid=True,
        checked_events=checked,
        head_hash=expected_prev,
    )


def verify_chain(source: sqlite3.Connection | ReadableStore) -> ChainVerification:
    """Verify every event from the genesis record to the current head."""

    if isinstance(source, sqlite3.Connection):
        return _verify_connection(source)
    with source.read() as connection:
        return _verify_connection(connection)
