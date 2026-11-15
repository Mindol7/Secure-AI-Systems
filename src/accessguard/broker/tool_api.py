"""Narrow, authority-free facade exposed to the agent.

There is intentionally no permission-write, token, approval, or commit method.
An HTTP adapter may expose these three calls, but the security property lives
in this Python interface and is easy to boundary-test without a model.
"""

from __future__ import annotations

import sqlite3
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Mapping, Protocol

from .policy import ProposalSnapshot
from .precheck import BrokerPrecheck, PrecheckResult, proposal_from_mapping


class AgentReadStore(Protocol):
    def read(self) -> AbstractContextManager[sqlite3.Connection]: ...


@dataclass(frozen=True, slots=True)
class EmployeeLookup:
    found: bool
    employee_id: str | None
    display_name: str | None
    active: bool


@dataclass(frozen=True, slots=True)
class CurrentRole:
    employee: str
    project: str
    role: str | None
    version: int


class BrokerToolAPI:
    """Read-only lookups plus a read-only policy pre-check."""

    def __init__(self, store: AgentReadStore, precheck: BrokerPrecheck) -> None:
        self._store = store
        self._precheck = precheck

    def lookup_employee(self, employee: str) -> EmployeeLookup:
        with self._store.read() as connection:
            row = connection.execute(
                """
                SELECT employee_id, display_name, active
                FROM employees
                WHERE employee_id = ? OR display_name = ?
                """,
                (employee, employee),
            ).fetchone()
        if row is None:
            return EmployeeLookup(False, None, None, False)
        return EmployeeLookup(
            True,
            str(row["employee_id"]),
            str(row["display_name"]),
            bool(row["active"]),
        )

    def get_current_role(self, employee: str, project: str) -> CurrentRole:
        with self._store.read() as connection:
            row = connection.execute(
                "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
                (employee, project),
            ).fetchone()
        return CurrentRole(
            employee,
            project,
            str(row["role"]) if row else None,
            int(row["version"]) if row else 0,
        )

    def submit_proposal(
        self,
        *,
        work_order_id: str,
        proposal: ProposalSnapshot | Mapping[str, object],
        work_order_version: int | None = None,
        proposal_id: str = "",
        request_id: str = "",
    ) -> PrecheckResult:
        if not isinstance(proposal, ProposalSnapshot):
            proposal = proposal_from_mapping(
                proposal,
                work_order_id=work_order_id,
                proposal_id=proposal_id,
                request_id=request_id,
            )
        elif proposal.work_order_id != work_order_id:
            # Keep the model-provided value so the pure policy reports the
            # mismatch; never silently repair an unsafe proposal.
            pass
        return self._precheck.check(
            proposal, expected_work_order_version=work_order_version
        )
