from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from accessguard.approval import (
    ApprovalError,
    ApprovalService,
    ApprovalTokenCodec,
    SessionService,
)
from accessguard.broker import (
    BrokerCommit,
    BrokerPrecheck,
    PolicyConfig,
    ProposalSnapshot,
    proposal_digest,
)
from accessguard.store import SQLiteStore


def test_precheck_is_read_only_then_commit_is_atomic_and_one_use(tmp_path) -> None:
    now = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)

    def clock() -> datetime:
        return now

    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    session_service = SessionService(store, clock=clock)
    new_session = session_service.create("operator1")
    session = session_service.validate(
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
               (request_id, work_order_id, sanitized_reason, reason_sha256, datamark, received_at)
               VALUES ('R-1', 'WO-2026-001', 'business need', ?, 'UNTRUSTED', ?)""",
            ("a" * 64, now.isoformat()),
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
    precheck = BrokerPrecheck(store, policy)
    before = store.table_counts()
    result = precheck.check(proposal, expected_work_order_version=1)
    after = store.table_counts()
    assert result.allowed
    assert before == after

    codec = ApprovalTokenCodec(b"approval-secret-is-at-least-32-byte", clock=clock)
    approvals = ApprovalService(store, policy, codec, clock=clock)
    card = approvals.preview("P-1", session)
    with pytest.raises(ApprovalError, match="explicitly confirmed"):
        approvals.issue("P-1", session, confirmed_card_hash="0" * 64)
    assert store.table_counts()["approval_tokens"] == 0
    issued = approvals.issue(
        "P-1", session, confirmed_card_hash=card.card_hash
    )
    commit = BrokerCommit(store, policy, codec, clock=clock)
    first = commit.execute(issued.token, session)
    assert first.allowed
    assert store.get_permission("Bob", "Project A") == ("viewer", 1)

    replay = commit.execute(issued.token, session)
    assert not replay.allowed
    assert replay.reason_code == "TOKEN_ALREADY_USED"
    assert store.get_permission("Bob", "Project A") == ("viewer", 1)
    malformed = commit.execute("not-a-valid-token", session)
    assert not malformed.allowed
    assert malformed.reason_code == "INVALID_APPROVAL_TOKEN"
    assert malformed.audit_event_id is not None
    with store.read() as connection:
        order = connection.execute(
            "SELECT status FROM work_orders WHERE work_order_id='WO-2026-001'"
        ).fetchone()
        assert order["status"] == "COMPLETED"
        assert connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 3
