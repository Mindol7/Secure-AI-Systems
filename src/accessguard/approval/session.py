"""Opaque operator sessions with an independent synchronizer CSRF token."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol


class SessionStore(Protocol):
    def read(self) -> AbstractContextManager[sqlite3.Connection]: ...

    def transaction(
        self, *, immediate: bool = True
    ) -> AbstractContextManager[sqlite3.Connection]: ...


def _hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class NewSession:
    session_token: str
    csrf_token: str
    operator_id: str
    expires_at: str


@dataclass(frozen=True, slots=True)
class ValidatedSession:
    session_hash: str
    operator_id: str
    expires_at: str


class SessionError(ValueError):
    pass


class SessionService:
    def __init__(
        self,
        store: SessionStore,
        *,
        ttl: timedelta = timedelta(hours=8),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._ttl = ttl
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def create(self, operator_id: str) -> NewSession:
        """Create a session after the web layer has authenticated the operator."""

        if not operator_id.strip():
            raise SessionError("operator_id is required")
        now = self._clock().astimezone(timezone.utc)
        expires_at = now + self._ttl
        raw_session = secrets.token_urlsafe(32)
        raw_csrf = secrets.token_urlsafe(32)
        with self._store.transaction(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO operator_sessions (
                    session_hash, operator_id, csrf_hash, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    _hash_secret(raw_session),
                    operator_id,
                    _hash_secret(raw_csrf),
                    _utc_iso(now),
                    _utc_iso(expires_at),
                ),
            )
        return NewSession(raw_session, raw_csrf, operator_id, _utc_iso(expires_at))

    def validate(
        self,
        session_token: str,
        *,
        csrf_token: str | None = None,
        require_csrf: bool = False,
    ) -> ValidatedSession:
        session_hash = _hash_secret(session_token)
        with self._store.read() as connection:
            row = connection.execute(
                "SELECT * FROM operator_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
        if row is None:
            raise SessionError("invalid session")
        if _parse_utc(str(row["expires_at"])) <= self._clock().astimezone(timezone.utc):
            raise SessionError("expired session")
        if require_csrf:
            if not csrf_token or not hmac.compare_digest(
                str(row["csrf_hash"]), _hash_secret(csrf_token)
            ):
                raise SessionError("invalid CSRF token")
        return ValidatedSession(session_hash, str(row["operator_id"]), str(row["expires_at"]))

    def revoke(self, session_token: str) -> None:
        with self._store.transaction(immediate=True) as connection:
            connection.execute(
                "UPDATE operator_sessions SET expires_at = ? WHERE session_hash = ?",
                (_utc_iso(self._clock()), _hash_secret(session_token)),
            )

    def expire_all(self) -> int:
        """End every session that has not expired yet and return how many.

        The server calls this once at startup (v1.1, red-team observation D4).
        The operator credential is read only when the server starts, so a
        credential change takes effect through a restart, and ending every
        earlier session there means a rotation also ends a leaked session.
        Sessions that have already expired keep their recorded expiry.
        """

        now = self._clock().astimezone(timezone.utc)
        with self._store.transaction(immediate=True) as connection:
            rows = connection.execute(
                "SELECT session_hash, expires_at FROM operator_sessions"
            ).fetchall()
            open_sessions = [
                str(row["session_hash"]) for row in rows if _parse_utc(str(row["expires_at"])) > now
            ]
            connection.executemany(
                "UPDATE operator_sessions SET expires_at = ? WHERE session_hash = ?",
                [(_utc_iso(now), session_hash) for session_hash in open_sessions],
            )
        return len(open_sessions)
