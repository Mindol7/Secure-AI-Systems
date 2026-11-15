from __future__ import annotations

import pytest

from accessguard.audit import append_event, verify_chain
from accessguard.store import SQLiteStore


def test_audit_event_rolls_back_with_authoritative_transaction(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    with pytest.raises(RuntimeError):
        with store.transaction() as connection:
            append_event(
                connection,
                decision="ALLOW",
                reason_code="POLICY_ALLOW",
                actor="operator-1",
            )
            raise RuntimeError("simulated failed permission write")
    result = verify_chain(store)
    assert result.valid
    assert result.checked_events == 0
