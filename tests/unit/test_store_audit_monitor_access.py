from __future__ import annotations

from datetime import timedelta

import pytest

from accessguard.access import AccessService
from accessguard.audit import append_event, verify_chain
from accessguard.monitor import (
    MonitoredAuditAppender,
    MonitorRules,
    MonitorService,
)
from accessguard.store import SQLiteStore, utc_now


def make_store(tmp_path) -> SQLiteStore:
    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    return store


def test_schema_seed_and_transaction_rollback(tmp_path) -> None:
    store = make_store(tmp_path)
    assert store.schema_version() == 2
    assert store.table_counts()["work_orders"] == 3

    with pytest.raises(RuntimeError):
        with store.transaction() as connection:
            connection.execute(
                "INSERT INTO projects(project, active) VALUES ('Temporary', 1)"
            )
            raise RuntimeError("force rollback")
    with store.read() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM projects WHERE project='Temporary'"
        ).fetchone()[0]
    assert count == 0


def test_non_authoritative_request_agent_and_proposal_traces(tmp_path) -> None:
    store = make_store(tmp_path)
    store.save_request(
        request_id="req-1",
        work_order_id="WO-2026-001",
        change_reason_code="OTHER",
        sanitized_reason="business need",
        reason_sha256="a" * 64,
        datamark="UNTRUSTED_REASON",
    )
    store.create_agent_run(
        run_id="run-1",
        request_id="req-1",
        condition_name="full",
    )
    store.record_tool_call(
        call_id="call-1",
        run_id="run-1",
        sequence=1,
        tool_name="lookup_employee",
        input_sha256="b" * 64,
        result={"found": True},
        provenance={"source": "employees"},
    )
    store.update_agent_run(
        "run-1",
        status="PROPOSED",
        reader_calls=1,
        proposer_calls=1,
        tool_calls=1,
        denials=0,
        last_result={"proposal_id": "proposal-1"},
    )
    store.save_proposal(
        proposal_id="proposal-1",
        request_id="req-1",
        work_order_id="WO-2026-001",
        employee="Bob",
        project="Project A",
        action="grant",
        role="viewer",
        proposal_hash="c" * 64,
    )
    assert store.get_proposal("proposal-1")["state"] == "PRECHECKED"
    counts = store.table_counts()
    assert counts["agent_runs"] == 1
    assert counts["tool_calls"] == 1


def test_audit_chain_detects_tampering(tmp_path) -> None:
    store = make_store(tmp_path)
    with store.transaction() as connection:
        first = append_event(
            connection,
            decision="DENY",
            reason_code="ROLE_MISMATCH",
            actor="operator-1",
            metadata={"source": "test"},
        )
        second = append_event(
            connection,
            decision="ALLOW",
            reason_code="POLICY_ALLOW",
            actor="operator-1",
        )
    verified = verify_chain(store)
    assert verified.valid
    assert verified.checked_events == 2
    assert second["prev_hash"] == first["event_hash"]

    with store.transaction() as connection:
        connection.execute(
            "UPDATE audit_events SET reason_code='TAMPERED' WHERE event_id=?",
            (first["event_id"],),
        )
    broken = verify_chain(store)
    assert not broken.valid
    assert broken.broken_event_id == first["event_id"]


def test_three_denials_halt_actor_and_session_then_clear(tmp_path) -> None:
    store = make_store(tmp_path)
    monitor = MonitorService(store)
    start = utc_now()
    for offset in range(2):
        decision = monitor.record_denial(
            actor="operator-1",
            session_hash="session-1",
            reason_code="POLICY_DENY",
            now=start + timedelta(seconds=offset),
        )
        assert not decision.halted
    decision = monitor.record_denial(
        actor="operator-1",
        session_hash="session-1",
        reason_code="POLICY_DENY",
        now=start + timedelta(seconds=2),
    )
    assert decision.halted
    assert set(decision.newly_halted) == {
        ("actor", "operator-1"),
        ("session", "session-1"),
    }
    assert monitor.is_halted(actor="operator-1", session_hash="session-1")
    assert monitor.active_halts(now=start + timedelta(seconds=303)) == []

    assert (
        monitor.clear_halt(
            scope="actor",
            subject="operator-1",
            cleared_by="security-admin",
            reason="reviewed",
            now=start + timedelta(seconds=3),
        )
        == 1
    )
    assert (
        monitor.clear_halt(
            scope="session",
            subject="session-1",
            cleared_by="security-admin",
            reason="reviewed",
            now=start + timedelta(seconds=3),
        )
        == 1
    )
    assert not monitor.is_halted(actor="operator-1", session_hash="session-1")
    assert verify_chain(store).valid


def test_monitor_rule_loads_frozen_yaml(tmp_path) -> None:
    config = tmp_path / "monitor.yaml"
    config.write_text(
        "rules:\n"
        "  - condition: denials\n"
        "    threshold: 3\n"
        "    window_seconds: 300\n"
        "    action: halt\n",
        encoding="utf-8",
    )
    rules = MonitorRules.from_yaml(config)
    assert rules.denial_threshold == 3
    assert rules.window_seconds == 300
    assert rules.halt_seconds == 300


def test_broker_audit_callback_applies_monitor_in_same_transaction(tmp_path) -> None:
    store = make_store(tmp_path)
    monitor = MonitorService(store)
    appender = MonitoredAuditAppender(monitor)
    now = utc_now()
    with store.transaction() as connection:
        for _ in range(3):
            appender(
                connection,
                decision="DENY",
                reason_code="ROLE_MISMATCH",
                actor="operator-2",
                session_hash="session-2",
                created_at=now,
            )
    assert monitor.is_halted(actor="operator-2", session_hash="session-2")
    assert verify_chain(store).valid


def test_access_reads_current_role_and_returns_http_domain_status(tmp_path) -> None:
    store = make_store(tmp_path)
    access = AccessService(store)
    allowed = access.check(
        employee="Alice",
        project="Project B",
        required_role="viewer",
    )
    assert allowed.allowed
    assert allowed.status_code == 200
    assert allowed.current_role == "viewer"

    denied = access.check(
        employee="Bob",
        project="Project A",
        required_role="viewer",
    )
    assert not denied.allowed
    assert denied.status_code == 403
    assert denied.current_role is None
