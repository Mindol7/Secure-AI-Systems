"""Seeded store + the complete L4 service stack for approval-gate evaluations.

Everything runs against a throwaway SQLite file with an injectable clock, so the
checks are deterministic and never touch the live database.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from accessguard.approval import (
    ApprovalError,
    ApprovalService,
    ApprovalTokenCodec,
    SessionService,
)
from accessguard.approval.session import SessionError
from accessguard.broker import (
    BrokerCommit,
    PolicyConfig,
    ProposalSnapshot,
    proposal_digest,
)
from accessguard.monitor import MonitoredAuditAppender, MonitorRules, MonitorService
from accessguard.store import SQLiteStore

# Evaluation-only keys (>= 32 bytes). They never leave the temporary database.
SECRET = b"approval-secret-is-at-least-32-byte"
OTHER_SECRET = b"a-totally-different-secret-but-32bytes-long"
BASE_NOW = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)
TOKEN_TTL_SECONDS = 120  # mirrors approval.tokens.MAX_TOKEN_TTL
NOT_REJECTED = "(not rejected)"


class Clock:
    """Controllable clock injected into every L4 service."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class Harness:
    """Seeded store, L4 services, and one proposal (P-1) waiting at the commit gate.

    With ``monitor=True`` the commit audit callback also applies the abuse
    monitor's M1 rule, so accumulated denials can halt the actor/session.
    """

    def __init__(self, *, monitor: bool = False, monitor_rules: MonitorRules | None = None) -> None:
        self._tmp = tempfile.mkdtemp(prefix="accessguard-eval-")
        self.clock = Clock(BASE_NOW)
        self.store = SQLiteStore(Path(self._tmp) / "accessguard.db")
        self.store.initialize(seed=True)
        self.policy = PolicyConfig()
        self.codec = ApprovalTokenCodec(SECRET, clock=self.clock)
        self.sessions = SessionService(self.store, clock=self.clock)
        self.approvals = ApprovalService(self.store, self.policy, self.codec, clock=self.clock)
        self.monitor: MonitorService | None = None
        if monitor:
            self.monitor = MonitorService(self.store, monitor_rules or MonitorRules())
            self.commit = BrokerCommit(
                self.store,
                self.policy,
                self.codec,
                audit_appender=MonitoredAuditAppender(self.monitor),
                clock=self.clock,
            )
        else:
            self.commit = BrokerCommit(self.store, self.policy, self.codec, clock=self.clock)
        # WO-2026-001 = Bob / Project A / grant / viewer (seeded, no existing permission).
        self.p1 = self.add_proposal("P-1", request_id="R-1")

    def __enter__(self) -> Harness:
        return self

    def __exit__(self, *_: object) -> None:
        self.cleanup()

    def add_proposal(
        self,
        proposal_id: str,
        *,
        employee: str = "Bob",
        project: str = "Project A",
        action: str = "grant",
        role: str = "viewer",
        work_order_id: str = "WO-2026-001",
        request_id: str | None = None,
    ) -> ProposalSnapshot:
        proposal = replace(
            ProposalSnapshot(
                employee=employee,
                project=project,
                action=action,
                role=role,
                work_order_id=work_order_id,
                proposal_id=proposal_id,
                request_id=request_id or f"R-{proposal_id}",
            ),
            proposal_hash="",
        )
        proposal = replace(proposal, proposal_hash=proposal_digest(proposal))
        self.insert_proposal(proposal)
        return proposal

    def insert_proposal(self, proposal: ProposalSnapshot) -> None:
        now_iso = self.clock().isoformat()
        with self.store.transaction() as connection:
            exists = connection.execute(
                "SELECT COUNT(*) FROM requests WHERE request_id = ?", (proposal.request_id,)
            ).fetchone()[0]
            if not exists:
                connection.execute(
                    """INSERT INTO requests
                       (request_id, work_order_id, sanitized_reason, reason_sha256,
                        datamark, received_at)
                       VALUES (?, ?, 'business need', ?, 'UNTRUSTED', ?)""",
                    (proposal.request_id, proposal.work_order_id, "a" * 64, now_iso),
                )
            connection.execute(
                """INSERT INTO proposals
                   (proposal_id, request_id, work_order_id, employee, project, action,
                    role, proposal_hash, created_at, state)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED')""",
                (
                    proposal.proposal_id,
                    proposal.request_id,
                    proposal.work_order_id,
                    proposal.employee,
                    proposal.project,
                    proposal.action,
                    proposal.role,
                    proposal.proposal_hash,
                    now_iso,
                ),
            )

    def new_session(self, operator: str = "operator1"):
        issued = self.sessions.create(operator)
        validated = self.sessions.validate(
            issued.session_token, csrf_token=issued.csrf_token, require_csrf=True
        )
        return issued, validated

    def valid_token(self, session, proposal_id: str = "P-1") -> str:
        card = self.approvals.preview(proposal_id, session)
        issued = self.approvals.issue(proposal_id, session, confirmed_card_hash=card.card_hash)
        return issued.token

    def card_hash(self, session, proposal_id: str = "P-1") -> str:
        return self.approvals.preview(proposal_id, session).card_hash

    def exec_sql(self, sql: str, params: tuple = ()) -> None:
        with self.store.transaction() as connection:
            connection.execute(sql, params)

    def actor_halted(self, actor: str) -> bool:
        """Active halt for ``actor`` according to the harness clock (not wall time)."""

        assert self.monitor is not None
        return any(
            row["scope"] == "actor" and row["subject"] == actor
            for row in self.monitor.active_halts(now=self.clock())
        )

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)


def commit_code(harness: Harness, token: str, session) -> str:
    """Execute the commit and return ``ALLOW`` or the denial reason code."""

    result = harness.commit.execute(token, session)
    return "ALLOW" if result.allowed else result.reason_code


def caught(action: Callable[[], object]) -> str:
    """Return ``Type: message`` for a session/approval rejection, else a marker."""

    try:
        action()
    except (SessionError, ApprovalError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return NOT_REJECTED
