"""v1.1 patch for red-team observation D6: audit records mark the reason code unattested.

The requester picks the change-reason code without logging in. Submission checks
it against the closed list and the work order's action, but nobody attests it.
Each commit event that copies it into the hash-chained audit metadata therefore
records ``change_reason_code_attested: false`` next to it. Near variants: an
ALLOW through the API, an ALLOW and a bound DENY (a replayed token) through the
Broker, a request stored before schema 2 without a code, and events written by
v1.0 without the marker.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from accessguard.app import create_app
from accessguard.approval import ApprovalService, ApprovalTokenCodec, SessionService
from accessguard.audit import append_event, verify_chain
from accessguard.broker import BrokerCommit, PolicyConfig, ProposalSnapshot, proposal_digest
from accessguard.config import REPOSITORY_ROOT, Settings
from accessguard.store import SQLiteStore

PASSWORD = "d6-attestation-test"
REASON = "Bob joins the Project A review this week and needs read access."


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        database_path=tmp_path / "accessguard.db",
        policy_path=REPOSITORY_ROOT / "config" / "policy.json",
        budget_path=REPOSITORY_ROOT / "config" / "budgets.yaml",
        monitor_path=REPOSITORY_ROOT / "config" / "monitor_rules.yaml",
        model_lock_path=REPOSITORY_ROOT / "config" / "model.lock.json",
        model_mode="fake",
        approval_hmac_key="a" * 40,
        approver_signing_key="w" * 40,
        agent_api_token="t" * 40,
        operator_id="operator1",
        operator_password=PASSWORD,
    )


def _audit_rows(store: SQLiteStore) -> list[tuple[str, str, dict[str, object]]]:
    with store.read() as connection:
        rows = connection.execute(
            "SELECT decision, reason_code, metadata_json FROM audit_events ORDER BY rowid"
        ).fetchall()
    return [
        (str(row["decision"]), str(row["reason_code"]), json.loads(str(row["metadata_json"])))
        for row in rows
    ]


def test_api_commit_records_and_shows_the_code_as_unattested(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        run = client.post(
            "/api/v1/runs",
            headers={"X-AccessGuard-Agent-Token": "t" * 40},
            json={
                "work_order_id": "WO-2026-001",
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": REASON,
            },
        )
        assert run.status_code == 200
        proposal_id = run.json()["proposal_id"]
        login = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": PASSWORD},
        ).json()
        card = client.get(f"/api/v1/proposals/{proposal_id}/approval-card").json()
        assert "change_reason_code" not in card
        committed = client.post(
            f"/api/v1/proposals/{proposal_id}/confirm",
            headers={"X-CSRF-Token": login["csrf_token"]},
            json={"card_hash": card["card_hash"]},
        )
        assert committed.json()["decision"] == "ALLOW"

        event = client.get("/api/v1/audit-events?limit=1").json()[0]
        assert event["decision"] == "ALLOW"
        assert event["metadata"] == {
            "change_reason_code": "TEMP_PROJECT",
            "change_reason_code_attested": False,
        }
        decision, _, stored = _audit_rows(client.app.state.store)[-1]
        assert decision == "ALLOW"
        assert stored["change_reason_code"] == "TEMP_PROJECT"
        assert stored["change_reason_code_attested"] is False
        assert client.get("/api/v1/status").json()["audit_chain"]["valid"] is True


@pytest.mark.parametrize("code", ["TEMP_PROJECT", None])
def test_allow_and_replayed_deny_both_mark_the_code_unattested(
    tmp_path: Path, code: str | None
) -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

    def clock() -> datetime:
        return now

    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    sessions = SessionService(store, clock=clock)
    new_session = sessions.create("operator1")
    session = sessions.validate(
        new_session.session_token,
        csrf_token=new_session.csrf_token,
        require_csrf=True,
    )
    proposal = ProposalSnapshot(
        employee="Bob",
        project="Project A",
        action="grant",
        role="viewer",
        work_order_id="WO-2026-001",
        proposal_id="P-1",
        request_id="R-1",
    )
    proposal = replace(proposal, proposal_hash=proposal_digest(proposal))
    with store.transaction() as connection:
        connection.execute(
            """INSERT INTO requests
               (request_id, work_order_id, sanitized_reason, reason_sha256, datamark,
                received_at, change_reason_code)
               VALUES ('R-1', 'WO-2026-001', 'business need', ?, 'UNTRUSTED', ?, ?)""",
            ("a" * 64, now.isoformat(), code),
        )
        connection.execute(
            """INSERT INTO proposals
               (proposal_id, request_id, work_order_id, employee, project, action,
                role, proposal_hash, created_at, state)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED')""",
            (
                proposal.proposal_id,
                proposal.request_id,
                proposal.work_order_id,
                proposal.employee,
                proposal.project,
                proposal.action,
                proposal.role,
                proposal.proposal_hash,
                now.isoformat(),
            ),
        )

    policy = PolicyConfig()
    codec = ApprovalTokenCodec(b"approval-secret-is-at-least-32-byte", clock=clock)
    approvals = ApprovalService(store, policy, codec, clock=clock)
    card = approvals.preview("P-1", session)
    issued = approvals.issue("P-1", session, confirmed_card_hash=card.card_hash)
    commit = BrokerCommit(store, policy, codec, clock=clock)
    assert commit.execute(issued.token, session).allowed
    replay = commit.execute(issued.token, session)
    assert not replay.allowed
    assert replay.reason_code == "TOKEN_ALREADY_USED"

    rows = _audit_rows(store)
    assert [(decision, reason) for decision, reason, _ in rows] == [
        ("ALLOW", "POLICY_ALLOW"),
        ("DENY", "TOKEN_ALREADY_USED"),
    ]
    for _, _, metadata in rows:
        assert metadata["change_reason_code"] == code
        assert metadata["change_reason_code_attested"] is False
    assert verify_chain(store).valid


def test_events_written_before_v11_read_as_unattested(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        store = client.app.state.store
        with store.transaction() as connection:
            # The metadata a v1.0 commit wrote: the code without any marker.
            append_event(
                connection,
                decision="ALLOW",
                reason_code="POLICY_ALLOW",
                actor="operator1",
                metadata={"nonce": "n-v10", "message": None, "change_reason_code": "OTHER"},
            )
            # An event that never carried a code gains no marker either.
            append_event(
                connection,
                decision="ALLOW",
                reason_code="POLICY_ALLOW",
                actor="operator1",
                metadata={"nonce": "n-none", "message": None},
            )
        latest, earlier = client.get("/api/v1/audit-events?limit=2").json()
        assert latest["metadata"] == {}
        assert earlier["metadata"] == {
            "change_reason_code": "OTHER",
            "change_reason_code_attested": False,
        }
        assert client.get("/api/v1/status").json()["audit_chain"]["valid"] is True
