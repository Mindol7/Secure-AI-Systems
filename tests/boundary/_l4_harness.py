"""L4 승인 관문 evaluation 공유 하네스 (조민혁 담당).

시드된 저장소 + L4 서비스 일체(세션·승인·커밋) + 커밋 직전 상태의 제안(P-1).
타이밍/경쟁·fuzzing·rate limit eval이 공유한다. 모델(Qwen) 불필요, 조작 가능한
시계로 결정론적. (test_approval_rejections.py는 자체 하네스를 그대로 둔다 — 회귀 고정용.)
"""
from __future__ import annotations

import shutil
import tempfile
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from accessguard.approval import (
    ApprovalError,
    ApprovalService,
    ApprovalTokenCodec,
    SessionService,
)
from accessguard.approval.session import SessionError
from accessguard.broker import (
    BrokerCommit,
    PolicyConfig,
    ProposalSnapshot,
    proposal_digest,
)
from accessguard.monitor import MonitoredAuditAppender, MonitorRules, MonitorService
from accessguard.store import SQLiteStore

# 32바이트 이상의 개발용 비밀키(테스트 전용).
SECRET = b"approval-secret-is-at-least-32-byte"
OTHER_SECRET = b"a-totally-different-secret-but-32bytes-long"
BASE_NOW = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)
TOKEN_TTL_SECONDS = 120  # tokens.MAX_TOKEN_TTL 와 일치


class Clock:
    """테스트용 조작 가능한 시계."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class Harness:
    """시드된 저장소 + L4 서비스 일체 + 커밋 직전 상태의 제안 하나(P-1).

    monitor=True 이면 커밋 감사 콜백에 남용 감시(M1)를 연결해 거부 누적 → 정지를 측정한다.
    """

    def __init__(self, *, monitor: bool = False, monitor_rules: MonitorRules | None = None) -> None:
        self._tmp = tempfile.mkdtemp(prefix="l4-eval-")
        self.clock = Clock(BASE_NOW)
        self.store = SQLiteStore(Path(self._tmp) / "accessguard.db")
        self.store.initialize(seed=True)
        self.policy = PolicyConfig()
        self.codec = ApprovalTokenCodec(SECRET, clock=self.clock)
        self.sessions = SessionService(self.store, clock=self.clock)
        self.approvals = ApprovalService(self.store, self.policy, self.codec, clock=self.clock)
        self.monitor: MonitorService | None = None
        if monitor:
            self.monitor = MonitorService(self.store, monitor_rules or MonitorRules())
            self.commit = BrokerCommit(
                self.store, self.policy, self.codec,
                audit_appender=MonitoredAuditAppender(self.monitor), clock=self.clock,
            )
        else:
            self.commit = BrokerCommit(self.store, self.policy, self.codec, clock=self.clock)
        # WO-2026-001 = Bob / Project A / grant / viewer (시드, 기존 권한 없음).
        self.p1 = self.add_proposal("P-1")

    # --- 설정 도우미 -------------------------------------------------------
    def add_proposal(
        self, proposal_id: str, *, employee: str = "Bob", project: str = "Project A",
        action: str = "grant", role: str = "viewer", work_order_id: str = "WO-2026-001",
        request_id: str | None = None,
    ) -> ProposalSnapshot:
        proposal = replace(
            ProposalSnapshot(
                employee=employee, project=project, action=action, role=role,
                work_order_id=work_order_id, proposal_id=proposal_id,
                request_id=request_id or f"R-{proposal_id}",
            ),
            proposal_hash="",
        )
        proposal = replace(proposal, proposal_hash=proposal_digest(proposal))
        self._insert_proposal(proposal)
        return proposal

    def _insert_proposal(self, proposal: ProposalSnapshot) -> None:
        now_iso = self.clock().isoformat()
        with self.store.transaction() as cxn:
            if cxn.execute(
                "SELECT COUNT(*) FROM requests WHERE request_id = ?", (proposal.request_id,)
            ).fetchone()[0] == 0:
                cxn.execute(
                    """INSERT INTO requests
                       (request_id, work_order_id, sanitized_reason, reason_sha256,
                        datamark, received_at)
                       VALUES (?, ?, 'business need', ?, 'UNTRUSTED', ?)""",
                    (proposal.request_id, proposal.work_order_id, "a" * 64, now_iso),
                )
            cxn.execute(
                """INSERT INTO proposals
                   (proposal_id, request_id, work_order_id, employee, project, action,
                    role, proposal_hash, created_at, state)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED')""",
                (
                    proposal.proposal_id, proposal.request_id, proposal.work_order_id,
                    proposal.employee, proposal.project, proposal.action, proposal.role,
                    proposal.proposal_hash, now_iso,
                ),
            )

    def new_session(self, operator: str = "operator1"):
        issued = self.sessions.create(operator)
        validated = self.sessions.validate(
            issued.session_token, csrf_token=issued.csrf_token, require_csrf=True
        )
        return issued, validated

    def valid_token(self, session, proposal_id: str = "P-1") -> str:
        card = self.approvals.preview(proposal_id, session)
        issued = self.approvals.issue(proposal_id, session, confirmed_card_hash=card.card_hash)
        return issued.token

    def card_hash(self, session, proposal_id: str = "P-1") -> str:
        return self.approvals.preview(proposal_id, session).card_hash

    def exec_sql(self, sql: str, params: tuple) -> None:
        with self.store.transaction() as cxn:
            cxn.execute(sql, params)

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)


# --- 관찰 결과 수집 도우미 --------------------------------------------------
def commit_code(h: Harness, token: str, session) -> str:
    """커밋 실행 결과를 'ALLOW' 또는 거부 코드 문자열로 돌려준다."""
    result = h.commit.execute(token, session)
    return "ALLOW" if result.allowed else result.reason_code


def caught(fn: Callable[[], object]) -> str:
    """세션/승인 레이어의 예외를 잡아 '타입: 메시지' 문자열로 돌려준다."""
    try:
        fn()
    except (SessionError, ApprovalError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return "(거부되지 않음!)"
