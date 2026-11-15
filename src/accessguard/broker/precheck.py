"""Read-only proposal pre-check.

No row is inserted or updated here and no approval token is created.  The
result is only an observation for the agent loop; commit repeats the same
policy under ``BEGIN IMMEDIATE``.
"""

from __future__ import annotations

import sqlite3
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from typing import Mapping, Protocol

from .policy import (
    PermissionSnapshot,
    PolicyConfig,
    PolicyDecision,
    ProposalSnapshot,
    WorkOrderSnapshot,
    evaluate_policy,
    proposal_digest,
)


class ReadStore(Protocol):
    def read(self) -> AbstractContextManager[sqlite3.Connection]: ...


@dataclass(frozen=True, slots=True)
class PrecheckResult:
    decision: PolicyDecision
    proposal: ProposalSnapshot
    work_order: WorkOrderSnapshot | None
    permission: PermissionSnapshot | None

    @property
    def allowed(self) -> bool:
        return self.decision.allowed


def proposal_from_mapping(
    value: Mapping[str, object],
    *,
    work_order_id: str,
    proposal_id: str = "",
    request_id: str = "",
) -> ProposalSnapshot:
    """Normalize either API names (``employee_id``) or DB names."""

    allowed_keys = {"employee", "employee_id", "project", "project_id", "action", "role"}
    unknown = set(value) - allowed_keys
    if unknown:
        raise ValueError(f"unexpected proposal fields: {', '.join(sorted(unknown))}")
    if (
        "employee" in value
        and "employee_id" in value
        and value["employee"] != value["employee_id"]
    ):
        raise ValueError("employee aliases disagree")
    if (
        "project" in value
        and "project_id" in value
        and value["project"] != value["project_id"]
    ):
        raise ValueError("project aliases disagree")
    employee = value.get("employee", value.get("employee_id"))
    project = value.get("project", value.get("project_id"))
    required = {
        "employee": employee,
        "project": project,
        "action": value.get("action"),
        "role": value.get("role"),
    }
    if not all(isinstance(item, str) and item for item in required.values()):
        raise ValueError("proposal requires non-empty employee, project, action, and role")
    snapshot = ProposalSnapshot(
        employee=str(employee),
        project=str(project),
        action=str(required["action"]),
        role=str(required["role"]),
        work_order_id=work_order_id,
        proposal_id=proposal_id,
        request_id=request_id,
    )
    return replace(snapshot, proposal_hash=proposal_digest(snapshot))


class BrokerPrecheck:
    def __init__(self, store: ReadStore, policy: PolicyConfig) -> None:
        self._store = store
        self._policy = policy

    def check(
        self,
        proposal: ProposalSnapshot,
        *,
        expected_work_order_version: int | None = None,
    ) -> PrecheckResult:
        """Evaluate the current authoritative state without mutating it."""

        with self._store.read() as connection:
            order = connection.execute(
                """
                SELECT w.*, e.active AS employee_active, p.active AS project_active
                FROM work_orders AS w
                LEFT JOIN employees AS e ON e.display_name = w.employee
                LEFT JOIN projects AS p ON p.project = w.project
                WHERE w.work_order_id = ?
                """,
                (proposal.work_order_id,),
            ).fetchone()
            if order is None:
                decision = PolicyDecision(
                    False,
                    "WORK_ORDER_NOT_FOUND",
                    "The approved work order does not exist.",
                    self._policy.version,
                )
                return PrecheckResult(decision, proposal, None, None)

            work_order = WorkOrderSnapshot(
                work_order_id=str(order["work_order_id"]),
                employee=str(order["employee"]),
                project=str(order["project"]),
                action=str(order["action"]),
                approved_role=str(order["approved_role"]),
                version=int(order["version"]),
                status=str(order["status"]),
                employee_active=bool(order["employee_active"]),
                project_active=bool(order["project_active"]),
            )
            if (
                expected_work_order_version is not None
                and work_order.version != expected_work_order_version
            ):
                decision = PolicyDecision(
                    False,
                    "WORK_ORDER_VERSION_MISMATCH",
                    "Work order changed after the agent received its goal.",
                    self._policy.version,
                )
                return PrecheckResult(decision, proposal, work_order, None)
            current = connection.execute(
                "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
                (work_order.employee, work_order.project),
            ).fetchone()
            permission = PermissionSnapshot(
                role=str(current["role"]) if current else None,
                version=int(current["version"]) if current else 0,
            )

        normalized = proposal
        digest = proposal_digest(proposal)
        if not proposal.proposal_hash:
            normalized = replace(proposal, proposal_hash=digest)
        elif proposal.proposal_hash != digest:
            decision = PolicyDecision(
                False,
                "PROPOSAL_HASH_MISMATCH",
                "Proposal content does not match its digest.",
                self._policy.version,
            )
            return PrecheckResult(decision, proposal, work_order, permission)
        decision = evaluate_policy(work_order, normalized, permission, self._policy)
        return PrecheckResult(decision, normalized, work_order, permission)
