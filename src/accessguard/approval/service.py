"""Build an exact confirmation card and persist its short-lived token."""

from __future__ import annotations

import hmac
import sqlite3
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from typing import Callable, Protocol

from accessguard.broker.policy import (
    PermissionSnapshot,
    PolicyConfig,
    ProposalSnapshot,
    WorkOrderSnapshot,
    evaluate_policy,
    proposal_digest,
)

from .models import ApprovalCard, IssuedApproval
from .session import ValidatedSession, _parse_utc
from .tokens import ApprovalTokenCodec, token_hash


class ApprovalStore(Protocol):
    def read(self) -> AbstractContextManager[sqlite3.Connection]: ...

    def transaction(
        self, *, immediate: bool = True
    ) -> AbstractContextManager[sqlite3.Connection]: ...


class ApprovalError(ValueError):
    pass


class ApprovalService:
    def __init__(
        self,
        store: ApprovalStore,
        policy: PolicyConfig,
        token_codec: ApprovalTokenCodec,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._policy = policy
        self._codec = token_codec
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def preview(self, proposal_id: str, session: ValidatedSession) -> ApprovalCard:
        """Build the read-only card shown by the confirmation GET page."""

        with self._store.read() as connection:
            card, _, _, _ = self._build_card(
                connection, proposal_id, session, self._clock().astimezone(timezone.utc)
            )
        return card

    def issue(
        self,
        proposal_id: str,
        session: ValidatedSession,
        *,
        confirmed_card_hash: str,
    ) -> IssuedApproval:
        """Rebuild a confirmed card and issue its token (POST path only)."""

        with self._store.transaction(immediate=True) as connection:
            now = self._clock().astimezone(timezone.utc)
            card, proposal, work_order, permission = self._build_card(
                connection, proposal_id, session, now
            )
            if not confirmed_card_hash or not hmac.compare_digest(
                confirmed_card_hash, card.card_hash
            ):
                raise ApprovalError("confirmation card changed or was not explicitly confirmed")
            raw_token, claims = self._codec.issue(
                proposal_id=proposal.proposal_id,
                work_order_id=work_order.work_order_id,
                proposal_hash=proposal.proposal_hash,
                card_hash=card.card_hash,
                work_order_version=work_order.version,
                permission_version=permission.version,
                operator_id=session.operator_id,
                session_hash=session.session_hash,
            )
            created_at = datetime.fromtimestamp(claims.issued_at, timezone.utc).isoformat()
            expires_at = datetime.fromtimestamp(claims.expires_at, timezone.utc).isoformat()
            connection.execute(
                """
                INSERT INTO approval_tokens (
                    token_hash, nonce, proposal_id, work_order_id, operator_id,
                    session_hash, card_hash, proposal_hash,
                    expected_work_order_version, expected_permission_version,
                    created_at, expires_at, used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    token_hash(raw_token), claims.nonce, proposal.proposal_id,
                    work_order.work_order_id, session.operator_id,
                    session.session_hash, card.card_hash, proposal.proposal_hash,
                    work_order.version, permission.version, created_at, expires_at,
                ),
            )
        return IssuedApproval(card, raw_token, expires_at)

    def _build_card(
        self,
        connection: sqlite3.Connection,
        proposal_id: str,
        session: ValidatedSession,
        now: datetime,
    ) -> tuple[ApprovalCard, ProposalSnapshot, WorkOrderSnapshot, PermissionSnapshot]:
        session_row = connection.execute(
            "SELECT * FROM operator_sessions WHERE session_hash = ?",
            (session.session_hash,),
        ).fetchone()
        if (
            session_row is None
            or str(session_row["operator_id"]) != session.operator_id
            or _parse_utc(str(session_row["expires_at"])) <= now
        ):
            raise ApprovalError("operator session is no longer valid")
        proposal_row = connection.execute(
            "SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)
        ).fetchone()
        if proposal_row is None:
            raise ApprovalError("proposal not found")
        order_row = connection.execute(
            """
            SELECT w.*, e.active AS employee_active, p.active AS project_active
            FROM work_orders AS w
            LEFT JOIN employees AS e ON e.display_name = w.employee
            LEFT JOIN projects AS p ON p.project = w.project
            WHERE w.work_order_id = ?
            """,
            (proposal_row["work_order_id"],),
        ).fetchone()
        if order_row is None:
            raise ApprovalError("work order not found")
        permission_row = connection.execute(
            "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
            (order_row["employee"], order_row["project"]),
        ).fetchone()
        proposal = ProposalSnapshot(
            proposal_id=str(proposal_row["proposal_id"]),
            request_id=str(proposal_row["request_id"]),
            work_order_id=str(proposal_row["work_order_id"]),
            employee=str(proposal_row["employee"]),
            project=str(proposal_row["project"]),
            action=str(proposal_row["action"]),
            role=str(proposal_row["role"]),
            proposal_hash=str(proposal_row["proposal_hash"]),
            state=str(proposal_row["state"]),
        )
        if proposal.proposal_hash != proposal_digest(proposal):
            raise ApprovalError("stored proposal hash does not match its content")
        order = WorkOrderSnapshot(
            work_order_id=str(order_row["work_order_id"]),
            employee=str(order_row["employee"]),
            project=str(order_row["project"]),
            action=str(order_row["action"]),
            approved_role=str(order_row["approved_role"]),
            version=int(order_row["version"]),
            status=str(order_row["status"]),
            employee_active=bool(order_row["employee_active"]),
            project_active=bool(order_row["project_active"]),
        )
        permission = PermissionSnapshot(
            role=str(permission_row["role"]) if permission_row else None,
            version=int(permission_row["version"]) if permission_row else 0,
        )
        decision = evaluate_policy(order, proposal, permission, self._policy)
        if not decision.allowed:
            raise ApprovalError(f"{decision.reason_code}: {decision.message}")
        card = ApprovalCard(
            proposal_id=proposal.proposal_id,
            request_id=proposal.request_id,
            work_order_id=order.work_order_id,
            employee=proposal.employee,
            project=proposal.project,
            action=proposal.action,
            proposed_role=proposal.role,
            approved_role=order.approved_role,
            before_role=permission.role,
            after_role=proposal.role if proposal.action == "grant" else None,
            proposal_hash=proposal.proposal_hash,
            work_order_version=order.version,
            permission_version=permission.version,
            policy_version=decision.policy_version,
        )
        return card, proposal, order, permission
