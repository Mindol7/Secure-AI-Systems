"""Adapters that join model-side protocols to authority-side services.

Keeping these imports in the composition layer preserves the package boundary:
the agent package knows only ``AgentToolClient`` and never imports the Broker or
SQLite implementation.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any
from uuid import uuid4

from accessguard.agent.provenance import observation
from accessguard.agent.tools import AgentToolClient, ToolCallError, ToolName
from accessguard.broker.precheck import proposal_from_mapping
from accessguard.broker.tool_api import BrokerToolAPI
from accessguard.common.contracts import ToolObservation
from accessguard.store import SQLiteStore, utc_iso


class InProcessAgentTools(AgentToolClient):
    """Authority-free tool surface injected into one agent run."""

    def __init__(
        self,
        api: BrokerToolAPI,
        store: SQLiteStore,
        *,
        request_id: str,
        model_name: str,
        model_digest: str | None,
    ) -> None:
        self._api = api
        self._store = store
        self._request_id = request_id
        self._model_name = model_name
        self._model_digest = model_digest
        self.last_proposal_id: str | None = None
        self.last_precheck: dict[str, object] | None = None

    def call(self, name: ToolName, arguments: dict[str, Any]) -> ToolObservation:
        if name == "lookup_employee":
            result = self._api.lookup_employee(str(arguments["employee"]))
            return observation(
                name,
                ok=result.found and result.active,
                values=asdict(result),
                source="directory_db",
                reason_code=None if result.found and result.active else "EMPLOYEE_NOT_ACTIVE",
            )
        if name == "get_current_role":
            result = self._api.get_current_role(
                str(arguments["employee"]), str(arguments["project"])
            )
            return observation(
                name,
                ok=True,
                values=asdict(result),
                source="permission_db",
            )
        if name != "submit_proposal":
            raise ToolCallError(f"tool is not allowlisted: {name}")

        order_id = str(arguments["work_order_id"])
        if not self._request_bound_to(order_id):
            # Second, independent defense: the tool layer already pins the work
            # order to the verified goal. The precheck side also refuses any order
            # that this run's server-issued request was not opened for.
            return observation(
                name,
                ok=False,
                values={},
                source="broker_precheck",
                reason_code="REQUEST_WORK_ORDER_MISMATCH",
            )
        order = self._store.get_work_order(order_id)
        if order is None:
            return observation(
                name,
                ok=False,
                values={},
                source="broker_precheck",
                reason_code="WORK_ORDER_NOT_FOUND",
            )
        if int(arguments["work_order_version"]) != int(order["version"]):
            return observation(
                name,
                ok=False,
                values={"current_version": int(order["version"])},
                source="broker_precheck",
                reason_code="WORK_ORDER_VERSION_MISMATCH",
            )

        proposal_id = f"prop-{uuid4().hex}"
        proposal = proposal_from_mapping(
            arguments["proposal"],
            work_order_id=order_id,
            proposal_id=proposal_id,
            request_id=self._request_id,
        )
        checked = self._api.submit_proposal(
            work_order_id=order_id,
            proposal=proposal,
            work_order_version=int(arguments["work_order_version"]),
        )
        state = "PRECHECKED" if checked.allowed else "DENIED"
        with self._store.transaction() as connection:
            connection.execute(
                """
                INSERT INTO proposals (
                    proposal_id, request_id, work_order_id, employee, project,
                    action, role, model_name, model_digest, proposal_hash,
                    created_at, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal.proposal_id,
                    proposal.request_id,
                    proposal.work_order_id,
                    proposal.employee,
                    proposal.project,
                    proposal.action,
                    proposal.role,
                    self._model_name,
                    self._model_digest,
                    proposal.proposal_hash,
                    utc_iso(),
                    state,
                ),
            )
        self.last_proposal_id = proposal_id
        self.last_precheck = {
            "allowed": checked.allowed,
            "reason_code": checked.decision.reason_code,
            "message": checked.decision.message,
            "policy_version": checked.decision.policy_version,
        }
        return observation(
            name,
            ok=checked.allowed,
            values={
                "proposal_id": proposal_id,
                "allowed": checked.allowed,
                "policy_version": checked.decision.policy_version,
            },
            source="broker_precheck",
            reason_code=checked.decision.reason_code,
        )

    def _request_bound_to(self, order_id: str) -> bool:
        """True only if this run's server-issued request was opened for ``order_id``.

        Mirrors the check in the HTTP agent-tools route so the in-process run path
        has it too. It runs before the work order is looked up, so a refused id
        never reveals whether that work order exists. A missing request row fails
        closed.
        """

        with self._store.read() as connection:
            row = connection.execute(
                "SELECT work_order_id FROM requests WHERE request_id = ?",
                (self._request_id,),
            ).fetchone()
        return row is not None and str(row["work_order_id"]) == order_id
