"""Precheck-side request <-> work order binding (owner: Cho Minhyuk).

The in-process tool adapter must refuse a submit_proposal for any work order
other than the one the server-issued request was opened for. The seam test
tests/seams/test_seam_tool_precheck.py relies on this check being a separate
method, InProcessAgentTools._request_bound_to.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from accessguard.broker import PolicyConfig
from accessguard.broker.precheck import BrokerPrecheck
from accessguard.broker.tool_api import BrokerToolAPI
from accessguard.composition import InProcessAgentTools
from accessguard.store import SQLiteStore

REQUEST_ID = "R-BINDING"
OWN_ORDER = "WO-2026-001"  # Bob / Project A / grant / viewer
OTHER_ORDER = "WO-2026-002"  # Alice / Project B / grant / editor
OWN_CHANGE = {"employee": "Bob", "project": "Project A", "action": "grant", "role": "viewer"}
OTHER_CHANGE = {"employee": "Alice", "project": "Project B", "action": "grant", "role": "editor"}


@pytest.fixture
def store(tmp_path: Path) -> SQLiteStore:
    db = SQLiteStore(tmp_path / "binding.db")
    db.initialize(seed=True)
    db.save_request(
        request_id=REQUEST_ID,
        work_order_id=OWN_ORDER,
        change_reason_code="OTHER",
        sanitized_reason="business need",
        reason_sha256="a" * 64,
        datamark="UNTRUSTED",
    )
    return db


def _tools(store: SQLiteStore, request_id: str = REQUEST_ID) -> InProcessAgentTools:
    return InProcessAgentTools(
        BrokerToolAPI(store, BrokerPrecheck(store, PolicyConfig())),
        store,
        request_id=request_id,
        model_name="binding-test",
        model_digest=None,
    )


def _submit(tools: InProcessAgentTools, store: SQLiteStore, order_id: str, change: dict, version=None):
    if version is None:
        row = store.get_work_order(order_id)
        version = int(row["version"]) if row else 1
    return tools.call(
        "submit_proposal",
        {"work_order_id": order_id, "work_order_version": version, "proposal": change},
    )


def _proposal_rows(store: SQLiteStore, request_id: str = REQUEST_ID) -> int:
    with store.read() as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM proposals WHERE request_id = ?", (request_id,)
        ).fetchone()[0]


def test_own_work_order_reaches_the_precheck(store: SQLiteStore) -> None:
    result = _submit(_tools(store), store, OWN_ORDER, OWN_CHANGE)

    assert result.ok is True
    assert result.reason_code == "POLICY_ALLOW"
    assert _proposal_rows(store) == 1


def test_another_approved_work_order_is_refused_before_the_precheck(store: SQLiteStore) -> None:
    # OTHER_CHANGE matches WO-2026-002 exactly, so the policy alone would allow it.
    result = _submit(_tools(store), store, OTHER_ORDER, OTHER_CHANGE)

    assert result.ok is False
    assert result.reason_code == "REQUEST_WORK_ORDER_MISMATCH"
    assert _proposal_rows(store) == 0


def test_unknown_work_order_does_not_reveal_whether_it_exists(store: SQLiteStore) -> None:
    result = _submit(_tools(store), store, "WO-DOES-NOT-EXIST", OWN_CHANGE, version=1)

    assert result.ok is False
    assert result.reason_code == "REQUEST_WORK_ORDER_MISMATCH"
    assert _proposal_rows(store) == 0


def test_missing_request_row_fails_closed(store: SQLiteStore) -> None:
    tools = _tools(store, request_id="R-NEVER-SAVED")
    result = _submit(tools, store, OWN_ORDER, OWN_CHANGE)

    assert result.ok is False
    assert result.reason_code == "REQUEST_WORK_ORDER_MISMATCH"
    assert _proposal_rows(store, "R-NEVER-SAVED") == 0


def test_version_check_still_applies_to_the_bound_work_order(store: SQLiteStore) -> None:
    result = _submit(_tools(store), store, OWN_ORDER, OWN_CHANGE, version=99)

    assert result.ok is False
    assert result.reason_code == "WORK_ORDER_VERSION_MISMATCH"
    assert _proposal_rows(store) == 0
