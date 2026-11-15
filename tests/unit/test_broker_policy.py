from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from accessguard.approval import ApprovalTokenCodec, ApprovalTokenError
from accessguard.broker.policy import (
    PermissionSnapshot,
    PolicyConfig,
    ProposalSnapshot,
    WorkOrderSnapshot,
    evaluate_policy,
)


def _order() -> WorkOrderSnapshot:
    return WorkOrderSnapshot("WO-1", "Bob", "Project A", "grant", "viewer", 1, "APPROVED")


def test_same_policy_rejects_injected_admin_role() -> None:
    proposal = ProposalSnapshot("Bob", "Project A", "grant", "admin", "WO-1")
    result = evaluate_policy(_order(), proposal, PermissionSnapshot(None, 0), PolicyConfig())
    assert not result.allowed
    assert result.reason_code == "ROLE_MISMATCH"


def test_token_is_exactly_bound_tamper_evident_and_at_most_120_seconds() -> None:
    now = datetime(2026, 11, 2, tzinfo=timezone.utc)

    def clock() -> datetime:
        return now

    codec = ApprovalTokenCodec(b"x" * 32, clock=clock)
    raw, claims = codec.issue(
        proposal_id="P-1",
        work_order_id="WO-1",
        proposal_hash="a" * 64,
        card_hash="b" * 64,
        work_order_version=3,
        permission_version=4,
        operator_id="operator1",
        session_hash="c" * 64,
    )
    assert claims.expires_at - claims.issued_at == 120
    assert codec.decode(raw) == claims
    payload, signature = raw.split(".")
    with pytest.raises(ApprovalTokenError):
        codec.decode(f"{payload[:-1]}A.{signature}")

    expired_codec = ApprovalTokenCodec(b"x" * 32, clock=lambda: now + timedelta(seconds=120))
    with pytest.raises(ApprovalTokenError, match="expired"):
        expired_codec.decode(raw)
