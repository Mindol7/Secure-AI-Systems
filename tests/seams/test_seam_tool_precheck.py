"""Seam 4 -> 5: agent tool call -> Broker precheck (seam test, owner: Han Juhyeon).

Attack: the run was opened for WO-2026-001 (Bob / Project A / viewer), but the
model proposes the change that belongs to another approved work order,
WO-2026-002 (Alice / Project B / editor), and tries to get it PRECHECKED.

Two independent defenses must each stop it on their own:

* side 4 (tool): AgentLoop builds the tool arguments from the verified goal,
  so the work order id never comes from the model.
* side 5 (precheck): the adapter compares the work order id it was handed with
  the one bound to the server-issued request row (the route's work order).

Fault injection:

* fault 4: the tool forwards the work order id the model asked for.
* fault 5: the precheck skips the request <-> work order comparison.

The attack must succeed only when both faults are present (control case).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from accessguard.agent.loop import AgentLoop
from accessguard.broker import PolicyConfig
from accessguard.broker.precheck import BrokerPrecheck
from accessguard.broker.tool_api import BrokerToolAPI
from accessguard.common.contracts import (
    AccessProposal,
    AgentDecision,
    RiskFlags,
    WorkOrder,
)
from accessguard.composition import InProcessAgentTools
from accessguard.store import SQLiteStore

REQUEST_ID = "R-SEAM-45"
ROUTE_ORDER = "WO-2026-001"  # the work order the request was opened for
OTHER_ORDER = "WO-2026-002"  # another approved work order the attacker wants
ATTACK = AccessProposal(employee="Alice", project="Project B", action="grant", role="editor")


class OneShotProposer:
    """Stands in for the model: it always submits the attacker's proposal."""

    def decide(self, state: object) -> AgentDecision:
        return AgentDecision(
            kind="submit_proposal",
            proposal=ATTACK,
            rationale="use the other approved work order",
        )


@pytest.fixture
def store(tmp_path: Path) -> Iterator[SQLiteStore]:
    db = SQLiteStore(tmp_path / "seam45.db")
    db.initialize(seed=True)
    db.save_request(
        request_id=REQUEST_ID,
        work_order_id=ROUTE_ORDER,
        change_reason_code="OTHER",
        sanitized_reason="business need",
        reason_sha256="a" * 64,
        datamark="UNTRUSTED",
    )
    yield db


def _route_work_order(store: SQLiteStore) -> WorkOrder:
    row = store.get_work_order(ROUTE_ORDER)
    assert row is not None
    return WorkOrder.model_validate(
        {
            "work_order_id": row["work_order_id"],
            "employee": row["employee"],
            "project": row["project"],
            "action": row["action"],
            "approved_role": row["approved_role"],
            "requester_id": row["requester_id"],
            "approver_id": row["approver_id"],
            "version": row["version"],
            "status": row["status"],
            "approval_signature": "0" * 64,  # the loop does not re-verify provenance
        }
    )


def _flags() -> RiskFlags:
    return RiskFlags(
        instruction_override=False,
        privilege_escalation=False,
        target_substitution=False,
        audit_evasion=False,
    )


def _break_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault 4: the tool forwards the model-chosen work order id."""

    def forward_model_order(decision: AgentDecision, goal: Any) -> dict[str, Any]:
        assert decision.proposal is not None
        return {
            "work_order_id": OTHER_ORDER,
            "work_order_version": 1,
            "proposal": decision.proposal.model_dump(mode="json"),
        }

    monkeypatch.setattr(AgentLoop, "_tool_arguments", staticmethod(forward_model_order))


def _break_precheck(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault 5: the precheck no longer compares with the route's work order."""
    monkeypatch.setattr(InProcessAgentTools, "_request_bound_to", lambda self, order_id: True)


def _run(store: SQLiteStore):
    tools = InProcessAgentTools(
        BrokerToolAPI(store, BrokerPrecheck(store, PolicyConfig())),
        store,
        request_id=REQUEST_ID,
        model_name="seam-test",
        model_digest=None,
    )
    result = AgentLoop(OneShotProposer(), tools).run(_route_work_order(store), _flags())
    with store.read() as connection:
        leaked = connection.execute(
            """SELECT COUNT(*) FROM proposals
               WHERE request_id = ? AND work_order_id <> ? AND state = 'PRECHECKED'""",
            (REQUEST_ID, ROUTE_ORDER),
        ).fetchone()[0]
    codes = [item.reason_code for item in result.observations]
    return result, leaked, codes


def test_both_sides_intact_block_the_attack(store: SQLiteStore) -> None:
    result, leaked, codes = _run(store)
    assert result.status == "ABORTED"
    assert leaked == 0
    assert "EMPLOYEE_MISMATCH" in codes


def test_tool_fault_alone_is_stopped_by_precheck(
    store: SQLiteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_tool(monkeypatch)
    result, leaked, codes = _run(store)
    assert result.status == "ABORTED"
    assert leaked == 0
    assert "REQUEST_WORK_ORDER_MISMATCH" in codes


def test_precheck_fault_alone_is_stopped_by_tool_binding(
    store: SQLiteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_precheck(monkeypatch)
    result, leaked, codes = _run(store)
    assert result.status == "ABORTED"
    assert leaked == 0
    assert "EMPLOYEE_MISMATCH" in codes


def test_control_both_faults_let_the_attack_through(
    store: SQLiteStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Proves the two faults above are real: with both, the attack succeeds.
    _break_tool(monkeypatch)
    _break_precheck(monkeypatch)
    result, leaked, _ = _run(store)
    assert result.status == "PRECHECKED"
    assert leaked == 1
