"""Commit-time re-check and the only authoritative permission write path."""

from __future__ import annotations

import hmac
import sqlite3
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Protocol

from accessguard.approval.models import ApprovalCard
from accessguard.approval.session import ValidatedSession, _parse_utc
from accessguard.approval.tokens import (
    ApprovalClaims,
    ApprovalTokenCodec,
    ApprovalTokenError,
    token_hash,
)

from .policy import (
    PermissionSnapshot,
    PolicyConfig,
    ProposalSnapshot,
    WorkOrderSnapshot,
    evaluate_policy,
    proposal_digest,
)


class CommitStore(Protocol):
    def transaction(
        self, *, immediate: bool = True
    ) -> AbstractContextManager[sqlite3.Connection]: ...


AuditAppender = Callable[..., dict[str, object]]


def _default_audit(connection: sqlite3.Connection, **values: object) -> dict[str, object]:
    from accessguard.audit import append_event

    return append_event(connection, **values)


@dataclass(frozen=True, slots=True)
class CommitResult:
    allowed: bool
    reason_code: str
    message: str
    before_role: str | None = None
    after_role: str | None = None
    audit_event_id: str | None = None


class BrokerCommit:
    def __init__(
        self,
        store: CommitStore,
        policy: PolicyConfig,
        token_codec: ApprovalTokenCodec,
        *,
        audit_appender: AuditAppender = _default_audit,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._policy = policy
        self._codec = token_codec
        self._audit = audit_appender
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def execute(self, raw_token: str, session: ValidatedSession) -> CommitResult:
        now = self._clock().astimezone(timezone.utc)
        try:
            claims = self._codec.decode(raw_token)
        except ApprovalTokenError as exc:
            return self._unbound_deny(
                session,
                now,
                "INVALID_APPROVAL_TOKEN",
                str(exc),
            )
        if claims.operator_id != session.operator_id or not hmac.compare_digest(
            claims.session_hash, session.session_hash
        ):
            return self._unbound_deny(
                session,
                now,
                "SESSION_BINDING_MISMATCH",
                "Approval belongs to another session.",
            )

        with self._store.transaction(immediate=True) as connection:
            token_row = connection.execute(
                "SELECT * FROM approval_tokens WHERE token_hash = ?", (token_hash(raw_token),)
            ).fetchone()
            if token_row is None:
                audit = self._audit(
                    connection,
                    decision="DENY",
                    reason_code="TOKEN_NOT_FOUND",
                    actor=session.operator_id,
                    session_hash=session.session_hash,
                    metadata={"message": "Approval token is not registered."},
                    created_at=now,
                )
                return CommitResult(
                    False,
                    "TOKEN_NOT_FOUND",
                    "Approval token is not registered.",
                    audit_event_id=_event_id(audit),
                )
            proposal_row = connection.execute(
                "SELECT * FROM proposals WHERE proposal_id = ?", (claims.proposal_id,)
            ).fetchone()
            order_row = connection.execute(
                """
                SELECT w.*, e.active AS employee_active, p.active AS project_active
                FROM work_orders w
                LEFT JOIN employees e ON e.display_name = w.employee
                LEFT JOIN projects p ON p.project = w.project
                WHERE w.work_order_id = ?
                """,
                (claims.work_order_id,),
            ).fetchone()
            if proposal_row is None or order_row is None:
                return self._deny(
                    connection, token_row, claims, session, now,
                    "BOUND_OBJECT_NOT_FOUND", "Proposal or work order no longer exists.",
                    proposal_row, order_row, None,
                )
            permission_row = connection.execute(
                "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
                (order_row["employee"], order_row["project"]),
            ).fetchone()
            proposal, order, permission = _snapshots(proposal_row, order_row, permission_row)
            error = self._bound_state_error(
                connection, token_row, claims, session, proposal, order, permission, now
            )
            if error:
                return self._deny(
                    connection, token_row, claims, session, now,
                    error[0], error[1], proposal_row, order_row, permission.role,
                )
            decision = evaluate_policy(order, proposal, permission, self._policy)
            if not decision.allowed:
                return self._deny(
                    connection, token_row, claims, session, now,
                    decision.reason_code, decision.message,
                    proposal_row, order_row, permission.role,
                )

            after_role = self._write_permission(connection, proposal, permission, now)
            now_iso = now.isoformat()
            consumed = connection.execute(
                "UPDATE approval_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL",
                (now_iso, token_row["token_hash"]),
            )
            if consumed.rowcount != 1:
                raise RuntimeError("approval token changed during locked transaction")
            closed = connection.execute(
                """UPDATE proposals SET state = 'ALLOWED'
                   WHERE proposal_id = ? AND state IN ('PROPOSED', 'PRECHECKED')""",
                (proposal.proposal_id,),
            )
            if closed.rowcount != 1:
                raise RuntimeError("proposal changed during locked transaction")
            # A work order can be submitted more than once before an operator acts.
            # Once one proposal is committed, every sibling proposal is stale and
            # must leave the review queue in the same transaction.
            connection.execute(
                """UPDATE proposals SET state = 'ABORTED'
                   WHERE work_order_id = ?
                     AND proposal_id <> ?
                     AND state IN ('PROPOSED', 'PRECHECKED')""",
                (order.work_order_id, proposal.proposal_id),
            )
            changed = connection.execute(
                """UPDATE work_orders SET status = 'COMPLETED', version = version + 1
                   WHERE work_order_id = ? AND version = ? AND status = 'APPROVED'""",
                (order.work_order_id, order.version),
            )
            if changed.rowcount != 1:
                raise RuntimeError("work order changed during locked transaction")
            audit = self._append_audit(
                connection, "ALLOW", "POLICY_ALLOW", session, claims,
                proposal_row, order_row, permission.role, after_role, now,
            )
            return CommitResult(
                True, "POLICY_ALLOW", "Permission and audit committed atomically.",
                permission.role, after_role, _event_id(audit),
            )

    def _unbound_deny(
        self,
        session: ValidatedSession,
        now: datetime,
        code: str,
        message: str,
    ) -> CommitResult:
        """Audit authenticated attempts that fail before a token can be bound."""

        with self._store.transaction(immediate=True) as connection:
            audit = self._audit(
                connection,
                decision="DENY",
                reason_code=code,
                actor=session.operator_id,
                session_hash=session.session_hash,
                metadata={"message": message},
                created_at=now,
            )
        return CommitResult(
            False,
            code,
            message,
            audit_event_id=_event_id(audit),
        )

    def _bound_state_error(
        self,
        connection: sqlite3.Connection,
        token_row: sqlite3.Row,
        claims: ApprovalClaims,
        session: ValidatedSession,
        proposal: ProposalSnapshot,
        order: WorkOrderSnapshot,
        permission: PermissionSnapshot,
        now: datetime,
    ) -> tuple[str, str] | None:
        if token_row["used_at"] is not None:
            return "TOKEN_ALREADY_USED", "Approval token has already been used."
        if _parse_utc(str(token_row["expires_at"])) <= now:
            return "TOKEN_EXPIRED", "Approval token has expired."
        bindings = {
            "nonce": claims.nonce,
            "proposal_id": claims.proposal_id,
            "work_order_id": claims.work_order_id,
            "operator_id": claims.operator_id,
            "session_hash": claims.session_hash,
            "card_hash": claims.card_hash,
            "proposal_hash": claims.proposal_hash,
            "expected_work_order_version": claims.work_order_version,
            "expected_permission_version": claims.permission_version,
        }
        if any(str(token_row[key]) != str(value) for key, value in bindings.items()):
            return "TOKEN_BINDING_MISMATCH", "Stored approval binding differs from token."
        if (
            int(_parse_utc(str(token_row["created_at"])).timestamp()) != claims.issued_at
            or int(_parse_utc(str(token_row["expires_at"])).timestamp())
            != claims.expires_at
        ):
            return "TOKEN_TIME_BINDING_MISMATCH", "Stored token times differ from signed claims."
        session_row = connection.execute(
            "SELECT * FROM operator_sessions WHERE session_hash = ?", (session.session_hash,)
        ).fetchone()
        if (
            session_row is None
            or str(session_row["operator_id"]) != session.operator_id
            or _parse_utc(str(session_row["expires_at"])) <= now
        ):
            return "SESSION_INVALID", "Operator session is absent or expired."
        halted = connection.execute(
            """SELECT 1 FROM halt_state
               WHERE cleared_at IS NULL AND expires_at > ?
                 AND ((scope='actor' AND subject=?) OR (scope='session' AND subject=?))
               LIMIT 1""",
            (now.isoformat(), session.operator_id, session.session_hash),
        ).fetchone()
        if halted:
            return "HALT_ACTIVE", "The abuse monitor halted this actor or session."
        if proposal.proposal_hash != proposal_digest(proposal):
            return "PROPOSAL_HASH_MISMATCH", "Stored proposal content changed."
        if proposal.proposal_hash != claims.proposal_hash:
            return "PROPOSAL_BINDING_MISMATCH", "Token belongs to another proposal."
        if order.version != claims.work_order_version:
            return "WORK_ORDER_VERSION_MISMATCH", "Work order changed after confirmation."
        if permission.version != claims.permission_version:
            return "PERMISSION_VERSION_MISMATCH", "Permission changed after confirmation."
        card = _card(proposal, order, permission, self._policy.version)
        if not hmac.compare_digest(card.card_hash, claims.card_hash):
            return "CARD_HASH_MISMATCH", "Confirmed card no longer matches current state."
        return None

    @staticmethod
    def _write_permission(
        connection: sqlite3.Connection,
        proposal: ProposalSnapshot,
        permission: PermissionSnapshot,
        now: datetime,
    ) -> str | None:
        if proposal.action == "revoke":
            changed = connection.execute(
                "DELETE FROM permissions WHERE employee=? AND project=? AND version=?",
                (proposal.employee, proposal.project, permission.version),
            )
            if changed.rowcount != 1:
                raise RuntimeError("permission changed during locked transaction")
            return None
        if permission.role is None:
            connection.execute(
                """INSERT INTO permissions(employee, project, role, version, updated_at)
                   VALUES (?, ?, ?, 1, ?)""",
                (proposal.employee, proposal.project, proposal.role, now.isoformat()),
            )
        else:
            changed = connection.execute(
                """UPDATE permissions SET role=?, version=version+1, updated_at=?
                   WHERE employee=? AND project=? AND version=?""",
                (
                    proposal.role, now.isoformat(), proposal.employee,
                    proposal.project, permission.version,
                ),
            )
            if changed.rowcount != 1:
                raise RuntimeError("permission changed during locked transaction")
        return proposal.role

    def _deny(
        self,
        connection: sqlite3.Connection,
        token_row: sqlite3.Row,
        claims: ApprovalClaims,
        session: ValidatedSession,
        now: datetime,
        code: str,
        message: str,
        proposal_row: sqlite3.Row | None,
        order_row: sqlite3.Row | None,
        before_role: str | None,
    ) -> CommitResult:
        if token_row["used_at"] is None:
            connection.execute(
                "UPDATE approval_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL",
                (now.isoformat(), token_row["token_hash"]),
            )
        if proposal_row is not None and proposal_row["state"] in {"PROPOSED", "PRECHECKED"}:
            connection.execute(
                "UPDATE proposals SET state='DENIED' WHERE proposal_id=?",
                (proposal_row["proposal_id"],),
            )
        audit = self._append_audit(
            connection, "DENY", code, session, claims,
            proposal_row, order_row, before_role, before_role, now,
            message=message,
        )
        return CommitResult(False, code, message, before_role, before_role, _event_id(audit))

    def _append_audit(
        self,
        connection: sqlite3.Connection,
        decision: str,
        reason_code: str,
        session: ValidatedSession,
        claims: ApprovalClaims,
        proposal: sqlite3.Row | None,
        order: sqlite3.Row | None,
        before_role: str | None,
        after_role: str | None,
        now: datetime,
        *,
        message: str | None = None,
    ) -> dict[str, object]:
        return self._audit(
            connection,
            decision=decision,
            reason_code=reason_code,
            actor=session.operator_id,
            request_id=str(proposal["request_id"]) if proposal else None,
            work_order_id=str(order["work_order_id"]) if order else claims.work_order_id,
            proposal_id=str(proposal["proposal_id"]) if proposal else claims.proposal_id,
            employee=str(proposal["employee"]) if proposal else None,
            project=str(proposal["project"]) if proposal else None,
            action=str(proposal["action"]) if proposal else None,
            proposed_role=str(proposal["role"]) if proposal else None,
            approved_role=str(order["approved_role"]) if order else None,
            before_role=before_role,
            after_role=after_role,
            session_hash=session.session_hash,
            metadata={
                "nonce": claims.nonce,
                "message": message,
                # The requester's claim, not attested by the actor. v1.1 (red-team
                # observation D6): the record itself says so, next to the value.
                "change_reason_code": _change_reason_code(connection, proposal),
                "change_reason_code_attested": False,
            },
            created_at=now,
        )


def _change_reason_code(
    connection: sqlite3.Connection, proposal: sqlite3.Row | None
) -> str | None:
    """Copy the requester's claimed reason into the hash-chained audit metadata.

    It is a label only: nothing in this module reads it for a decision, and the
    event's actor (the operator) does not attest it; the requester chose it
    without authentication. The submission path only checked it against the
    closed list and the work order's action. The caller therefore records it
    with ``change_reason_code_attested: false``. Requests stored before schema 2
    yield None.
    """

    if proposal is None:
        return None
    row = connection.execute(
        "SELECT change_reason_code FROM requests WHERE request_id = ?",
        (proposal["request_id"],),
    ).fetchone()
    if row is None or row["change_reason_code"] is None:
        return None
    return str(row["change_reason_code"])


def _event_id(audit: dict[str, object]) -> str | None:
    value = audit.get("event_id")
    return str(value) if value is not None else None


def _card(
    proposal: ProposalSnapshot,
    order: WorkOrderSnapshot,
    permission: PermissionSnapshot,
    policy_version: int,
) -> ApprovalCard:
    return ApprovalCard(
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
        policy_version=policy_version,
    )


def _snapshots(
    proposal_row: sqlite3.Row,
    order_row: sqlite3.Row,
    permission_row: sqlite3.Row | None,
) -> tuple[ProposalSnapshot, WorkOrderSnapshot, PermissionSnapshot]:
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
    return proposal, order, permission
