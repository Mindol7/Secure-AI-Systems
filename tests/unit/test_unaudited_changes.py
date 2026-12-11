from pathlib import Path

import pytest

from accessguard.audit import append_event, verify_chain
from accessguard.monitor import find_unaudited_changes
from accessguard.store import SQLiteStore

ORDER = "WO-2026-001"
OTHER_ORDER = "WO-2026-002"


@pytest.fixture
def store(tmp_path: Path) -> SQLiteStore:
    database = SQLiteStore(tmp_path / "accessguard.db")
    database.initialize()
    return database


def test_seed_permissions_and_unfinished_orders_are_not_reported(store: SQLiteStore) -> None:
    assert store.table_counts()["permissions"] == 2
    assert find_unaudited_changes(store) == []


@pytest.mark.parametrize(
    ("audit_order", "decision", "expected"),
    [
        pytest.param(None, None, [ORDER], id="no-event"),
        pytest.param(ORDER, "DENY", [ORDER], id="same-order-deny"),
        pytest.param(OTHER_ORDER, "ALLOW", [ORDER], id="different-order-allow"),
        pytest.param(ORDER, "ALLOW", [], id="same-order-allow"),
    ],
)
def test_completed_work_requires_an_allow_for_the_same_order(
    store: SQLiteStore, audit_order: str | None, decision: str | None, expected: list[str]
) -> None:
    with store.transaction() as connection:
        connection.execute(
            "UPDATE work_orders SET status = 'COMPLETED' WHERE work_order_id = ?", (ORDER,)
        )
        if decision is not None:
            append_event(
                connection,
                decision=decision,
                reason_code="TEST_OUTCOME",
                actor="test-operator",
                work_order_id=audit_order,
            )

    before = verify_chain(store)
    assert before.valid
    assert find_unaudited_changes(store) == expected
    assert verify_chain(store) == before
