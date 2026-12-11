from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from accessguard.audit import append_event
from accessguard.store import SQLiteStore, utc_iso, utc_now


@dataclass(frozen=True)
class MonitorRules:
    denial_threshold: int = 3
    window_seconds: int = 300
    halt_seconds: int = 300

    def __post_init__(self) -> None:
        if self.denial_threshold < 1:
            raise ValueError("denial_threshold must be positive")
        if self.window_seconds < 1 or self.halt_seconds < 1:
            raise ValueError("monitor time windows must be positive")

    @classmethod
    def from_yaml(cls, path: str | Path) -> MonitorRules:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        rules = document.get("rules", []) if isinstance(document, dict) else []
        rule = next(
            (
                item
                for item in rules
                if isinstance(item, dict)
                and item.get("condition") == "denials"
                and item.get("action") == "halt"
            ),
            None,
        )
        if rule is None:
            raise ValueError("monitor config has no denials -> halt rule")
        window = int(rule["window_seconds"])
        return cls(
            denial_threshold=int(rule["threshold"]),
            window_seconds=window,
            halt_seconds=int(rule.get("halt_seconds", window)),
        )


@dataclass(frozen=True)
class HaltDecision:
    halted: bool
    newly_halted: tuple[tuple[str, str], ...]
    actor_denials: int
    session_denials: int | None
    expires_at: str | None


class MonitorService:
    """Apply the M1 rule: three denials in five minutes causes a timed halt."""

    def __init__(self, store: SQLiteStore, rules: MonitorRules | None = None) -> None:
        self.store = store
        self.rules = rules or MonitorRules()

    @staticmethod
    def _denial_count(
        connection: sqlite3.Connection,
        *,
        scope: str,
        subject: str,
        cutoff: str,
    ) -> int:
        if scope == "actor":
            field = "actor"
        elif scope == "session":
            field = "session_hash"
        else:
            raise ValueError(f"unknown monitor scope: {scope}")
        row = connection.execute(
            f"""
            SELECT COUNT(*) FROM audit_events
            WHERE decision = 'DENY' AND {field} = ? AND created_at >= ?
            """,
            (subject, cutoff),
        ).fetchone()
        return int(row[0])

    @staticmethod
    def _has_active_halt(
        connection: sqlite3.Connection,
        *,
        scope: str,
        subject: str,
        now: str,
    ) -> bool:
        row = connection.execute(
            """
            SELECT 1 FROM halt_state
            WHERE scope = ? AND subject = ? AND cleared_at IS NULL
              AND expires_at > ?
            LIMIT 1
            """,
            (scope, subject, now),
        ).fetchone()
        return row is not None

    def evaluate_and_halt(
        self,
        connection: sqlite3.Connection,
        *,
        actor: str,
        session_hash: str | None = None,
        now: datetime | None = None,
    ) -> HaltDecision:
        """Evaluate denial events inside the caller's transaction."""

        moment = (now or utc_now()).astimezone(timezone.utc)
        now_text = utc_iso(moment)
        cutoff = utc_iso(moment - timedelta(seconds=self.rules.window_seconds))
        expires_at = utc_iso(moment + timedelta(seconds=self.rules.halt_seconds))
        actor_denials = self._denial_count(
            connection,
            scope="actor",
            subject=actor,
            cutoff=cutoff,
        )
        session_denials = (
            self._denial_count(
                connection,
                scope="session",
                subject=session_hash,
                cutoff=cutoff,
            )
            if session_hash
            else None
        )

        newly_halted: list[tuple[str, str]] = []
        candidates = [("actor", actor, actor_denials)]
        if session_hash and session_denials is not None:
            candidates.append(("session", session_hash, session_denials))
        for scope, subject, count in candidates:
            if count < self.rules.denial_threshold:
                continue
            if self._has_active_halt(
                connection,
                scope=scope,
                subject=subject,
                now=now_text,
            ):
                continue
            connection.execute(
                """
                INSERT INTO halt_state (
                    halt_id, scope, subject, reason, activated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"halt-{uuid.uuid4().hex}",
                    scope,
                    subject,
                    f"{count} denials in {self.rules.window_seconds} seconds",
                    now_text,
                    expires_at,
                ),
            )
            append_event(
                connection,
                decision="HALT",
                reason_code="DENIAL_RATE_LIMIT",
                actor="monitor",
                session_hash=session_hash,
                metadata={
                    "scope": scope,
                    "subject": subject,
                    "trigger_actor": actor,
                    "denial_count": count,
                    "window_seconds": self.rules.window_seconds,
                    "expires_at": expires_at,
                },
                created_at=moment,
            )
            newly_halted.append((scope, subject))

        return HaltDecision(
            halted=bool(newly_halted) or any(
                self._has_active_halt(
                    connection,
                    scope=scope,
                    subject=subject,
                    now=now_text,
                )
                for scope, subject, _ in candidates
            ),
            newly_halted=tuple(newly_halted),
            actor_denials=actor_denials,
            session_denials=session_denials,
            expires_at=expires_at if newly_halted else None,
        )

    def record_denial(
        self,
        *,
        actor: str,
        reason_code: str,
        session_hash: str | None = None,
        request_id: str | None = None,
        proposal_id: str | None = None,
        metadata: dict[str, object] | None = None,
        now: datetime | None = None,
    ) -> HaltDecision:
        """Append a denial and evaluate the halt rule atomically."""

        with self.store.transaction() as connection:
            append_event(
                connection,
                decision="DENY",
                reason_code=reason_code,
                actor=actor,
                session_hash=session_hash,
                request_id=request_id,
                proposal_id=proposal_id,
                metadata=metadata,
                created_at=now,
            )
            return self.evaluate_and_halt(
                connection,
                actor=actor,
                session_hash=session_hash,
                now=now,
            )

    def is_halted(self, *, actor: str, session_hash: str | None = None) -> bool:
        return self.store.is_halted(actor=actor, session_hash=session_hash)

    def active_halts(self, *, now: datetime | None = None) -> list[dict[str, object]]:
        now_text = utc_iso(now)
        with self.store.read() as connection:
            rows = connection.execute(
                """
                SELECT * FROM halt_state
                WHERE cleared_at IS NULL AND expires_at > ?
                ORDER BY activated_at DESC
                """,
                (now_text,),
            ).fetchall()
        return [dict(row) for row in rows]

    def clear_halt(
        self,
        *,
        scope: str,
        subject: str,
        cleared_by: str,
        reason: str,
        now: datetime | None = None,
    ) -> int:
        if scope not in {"actor", "session"}:
            raise ValueError("scope must be 'actor' or 'session'")
        timestamp = utc_iso(now)
        with self.store.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE halt_state SET cleared_at = ?
                WHERE scope = ? AND subject = ? AND cleared_at IS NULL
                  AND expires_at > ?
                """,
                (timestamp, scope, subject, timestamp),
            )
            cleared = int(cursor.rowcount)
            if cleared:
                append_event(
                    connection,
                    decision="CLEAR",
                    reason_code="HALT_CLEARED",
                    actor=cleared_by,
                    metadata={
                        "scope": scope,
                        "subject": subject,
                        "reason": reason,
                        "cleared_count": cleared,
                    },
                    created_at=now,
                )
        return cleared


class MonitoredAuditAppender:
    """Broker audit callback that also applies M1 in the same transaction."""

    def __init__(self, monitor: MonitorService) -> None:
        self.monitor = monitor

    def __call__(
        self,
        connection: sqlite3.Connection,
        **values: Any,
    ) -> dict[str, object]:
        event = append_event(connection, **values)
        if values.get("decision") == "DENY":
            actor = str(values["actor"])
            session_hash = values.get("session_hash")
            created_at = values.get("created_at")
            self.monitor.evaluate_and_halt(
                connection,
                actor=actor,
                session_hash=str(session_hash) if session_hash else None,
                now=created_at if isinstance(created_at, datetime) else None,
            )
        return event


def find_unaudited_changes(store: SQLiteStore) -> list[str]:
    """Return completed work-order IDs without a matching ALLOW audit event."""
    with store.read() as connection:
        rows = connection.execute(
            """
            SELECT w.work_order_id
            FROM work_orders AS w
            WHERE w.status = 'COMPLETED'
              AND NOT EXISTS (
                  SELECT 1 FROM audit_events AS a
                  WHERE a.work_order_id = w.work_order_id AND a.decision = 'ALLOW'
              )
            ORDER BY w.work_order_id
            """
        ).fetchall()
    return [str(row["work_order_id"]) for row in rows]
