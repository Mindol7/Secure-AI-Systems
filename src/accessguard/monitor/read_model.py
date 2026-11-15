"""Read-only, allowlisted projection for the monitoring web page."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from accessguard.audit import verify_chain
from accessguard.store import SQLiteStore, utc_iso, utc_now


class MonitoringQueryService:
    """Build a safe dashboard snapshot without changing application state.

    Proposal/pre-check failures are intentionally separate from authoritative
    execution denials.  The former live in ``agent_runs``; only audit ``DENY``
    events contribute to the abuse-monitor halt rule.
    """

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def snapshot(
        self,
        *,
        window_seconds: int = 300,
        event_limit: int = 20,
        now: datetime | None = None,
    ) -> dict[str, object]:
        if not 60 <= window_seconds <= 86_400:
            raise ValueError("window_seconds must be between 60 and 86400")
        if not 1 <= event_limit <= 50:
            raise ValueError("event_limit must be between 1 and 50")

        moment = (now or utc_now()).astimezone(timezone.utc)
        generated_at = utc_iso(moment)
        cutoff = utc_iso(moment - timedelta(seconds=window_seconds))
        five_minute_cutoff = utc_iso(moment - timedelta(minutes=5))
        one_hour_cutoff = utc_iso(moment - timedelta(hours=1))

        with self.store.read() as connection:
            # Pin all cards, event rows and the chain check to one SQLite read
            # snapshot so an overlapping commit cannot produce mixed counts.
            connection.execute("BEGIN")
            runs = connection.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status='PROPOSED' THEN 1 ELSE 0 END) AS proposed,
                    SUM(CASE WHEN status='ABORTED' THEN 1 ELSE 0 END) AS aborted,
                    COALESCE(SUM(denials), 0) AS denials
                FROM agent_runs
                WHERE updated_at >= ?
                """,
                (cutoff,),
            ).fetchone()
            decisions = {
                str(row["decision"]): int(row["count"])
                for row in connection.execute(
                    """
                    SELECT decision, COUNT(*) AS count
                    FROM audit_events
                    WHERE created_at >= ?
                    GROUP BY decision
                    """,
                    (cutoff,),
                ).fetchall()
            }
            recent_denials = connection.execute(
                """
                SELECT
                    SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS five_minutes,
                    SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS one_hour
                FROM audit_events
                WHERE decision='DENY'
                """,
                (five_minute_cutoff, one_hour_cutoff),
            ).fetchone()
            halt_rows = connection.execute(
                """
                SELECT scope, reason, activated_at, expires_at
                FROM halt_state
                WHERE cleared_at IS NULL AND expires_at > ?
                ORDER BY activated_at DESC
                """,
                (generated_at,),
            ).fetchall()
            proposal_reasons = connection.execute(
                """
                SELECT abort_reason AS reason_code, COUNT(*) AS count
                FROM agent_runs
                WHERE updated_at >= ? AND status='ABORTED'
                  AND abort_reason IS NOT NULL
                GROUP BY abort_reason
                """,
                (cutoff,),
            ).fetchall()
            audit_reasons = connection.execute(
                """
                SELECT reason_code, COUNT(*) AS count
                FROM audit_events
                WHERE created_at >= ?
                GROUP BY reason_code
                """,
                (cutoff,),
            ).fetchall()
            proposal_events = connection.execute(
                """
                SELECT updated_at AS at, status, abort_reason
                FROM agent_runs
                WHERE updated_at >= ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (cutoff, event_limit),
            ).fetchall()
            audit_events = connection.execute(
                """
                SELECT created_at AS at, decision, reason_code
                FROM audit_events
                WHERE created_at >= ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (cutoff, event_limit),
            ).fetchall()
            chain = verify_chain(connection)

        top_reasons = [
            {
                "reason_code": str(row["reason_code"]),
                "count": int(row["count"]),
                "source": "proposal",
            }
            for row in proposal_reasons
        ] + [
            {
                "reason_code": str(row["reason_code"]),
                "count": int(row["count"]),
                "source": "audit",
            }
            for row in audit_reasons
        ]
        top_reasons.sort(key=lambda item: (-int(item["count"]), str(item["reason_code"])))

        recent_events: list[dict[str, object]] = []
        for row in proposal_events:
            status = str(row["status"])
            recent_events.append(
                {
                    "at": str(row["at"]),
                    "stage": "proposal",
                    "outcome": "REJECTED" if status == "ABORTED" else "PRECHECKED",
                    "reason_code": str(row["abort_reason"] or "BROKER_PRECHECK_PASSED"),
                }
            )
        for row in audit_events:
            decision = str(row["decision"])
            recent_events.append(
                {
                    "at": str(row["at"]),
                    "stage": "execution" if decision in {"ALLOW", "DENY"} else "monitor",
                    "outcome": decision,
                    "reason_code": str(row["reason_code"]),
                }
            )
        recent_events.sort(key=lambda item: str(item["at"]), reverse=True)

        active_halts = [
            {
                "scope": str(row["scope"]),
                "reason": str(row["reason"]),
                "activated_at": str(row["activated_at"]),
                "expires_at": str(row["expires_at"]),
            }
            for row in halt_rows
        ]
        return {
            "generated_at": generated_at,
            "window_seconds": window_seconds,
            "service": {
                "halted": bool(active_halts),
                "active_halts": active_halts,
            },
            "proposals": {
                "total": int(runs["total"] or 0),
                "proposed": int(runs["proposed"] or 0),
                "aborted": int(runs["aborted"] or 0),
                "denials": int(runs["denials"] or 0),
            },
            "commits": {
                "allow": decisions.get("ALLOW", 0),
                "deny": decisions.get("DENY", 0),
                "halt": decisions.get("HALT", 0),
                "clear": decisions.get("CLEAR", 0),
            },
            "recent_denials": {
                "five_minutes": int(recent_denials["five_minutes"] or 0),
                "one_hour": int(recent_denials["one_hour"] or 0),
            },
            "audit_chain": {
                "valid": chain.valid,
                "checked_events": chain.checked_events,
                "error": chain.error,
            },
            "top_reasons": top_reasons[:10],
            "recent_events": recent_events[:event_limit],
        }
