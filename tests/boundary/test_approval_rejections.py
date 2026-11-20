"""L4 승인 관문 거부 테스트 (조민혁 담당) — 20 거부 시나리오 + 1 정상 대조군.

목적
----
승인 토큰에 묶인 5개 자물쇠(내용 해시·1회용 nonce·작업지시서 버전·만료·운영자 카드)와
세션/CSRF, 그리고 커밋 직전 재검증이 **실제로 각각의 공격을 거부**하는지 결정론적으로 증명한다.
모델(Qwen)이 필요 없는 순수 아키텍처 테스트이며, 한 번 통과하면 영구 회귀 테스트로 남는다.

두 가지 방식으로 실행된다.
1. pytest:  ``uv run pytest tests/boundary/test_approval_rejections.py``  (CI 검증)
2. 리포트:  ``uv run python tests/boundary/test_approval_rejections.py``   (사람이 읽는 결과표)
"""

from __future__ import annotations

import shutil
import tempfile
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import pytest

from accessguard.approval import (
    ApprovalError,
    ApprovalService,
    ApprovalTokenCodec,
    SessionService,
)
from accessguard.approval.session import SessionError
from accessguard.approval.tokens import token_hash
from accessguard.broker import (
    BrokerCommit,
    PolicyConfig,
    ProposalSnapshot,
    proposal_digest,
)
from accessguard.store import SQLiteStore

# 32바이트 이상의 개발용 비밀키(테스트 전용).
SECRET = b"approval-secret-is-at-least-32-byte"
OTHER_SECRET = b"a-totally-different-secret-but-32bytes-long"
BASE_NOW = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)


class Clock:
    """테스트용 조작 가능한 시계."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class Harness:
    """시드된 저장소 + L4 서비스 일체 + 커밋 직전 상태의 제안 하나(P-1)."""

    def __init__(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="l4-reject-")
        self.clock = Clock(BASE_NOW)
        self.store = SQLiteStore(Path(self._tmp) / "accessguard.db")
        self.store.initialize(seed=True)
        self.policy = PolicyConfig()
        self.codec = ApprovalTokenCodec(SECRET, clock=self.clock)
        self.sessions = SessionService(self.store, clock=self.clock)
        self.approvals = ApprovalService(self.store, self.policy, self.codec, clock=self.clock)
        self.commit = BrokerCommit(self.store, self.policy, self.codec, clock=self.clock)
        # WO-2026-001 = Bob / Project A / grant / viewer (시드, 기존 권한 없음).
        self.p1 = replace(
            ProposalSnapshot(
                employee="Bob",
                project="Project A",
                action="grant",
                role="viewer",
                work_order_id="WO-2026-001",
                proposal_id="P-1",
                request_id="R-1",
            ),
            proposal_hash="",
        )
        self.p1 = replace(self.p1, proposal_hash=proposal_digest(self.p1))
        self._insert_proposal(self.p1)

    # --- 설정 도우미 -------------------------------------------------------
    def _insert_proposal(self, proposal: ProposalSnapshot) -> None:
        now_iso = self.clock().isoformat()
        with self.store.transaction() as cxn:
            cxn.execute(
                "SELECT 1 FROM requests WHERE request_id = ?", (proposal.request_id,)
            )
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

    def exec_sql(self, sql: str, params: tuple) -> None:
        with self.store.transaction() as cxn:
            cxn.execute(sql, params)

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)


# --- 관찰 결과 수집 도우미 --------------------------------------------------
def _commit_code(h: Harness, token: str, session) -> str:
    result = h.commit.execute(token, session)
    return "ALLOW" if result.allowed else result.reason_code


def _caught(fn: Callable[[], object]) -> str:
    """세션/승인 레이어의 예외를 잡아 '타입: 메시지' 문자열로 돌려준다."""
    try:
        fn()
    except (SessionError, ApprovalError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return "(거부되지 않음!)"


# ===========================================================================
#  20개 거부 시나리오 + 1개 정상 대조군
# ===========================================================================
@dataclass(frozen=True)
class Case:
    num: str
    bucket: str  # 분류
    scenario: str  # 공격 시나리오(변조한 것 포함)
    expect: str  # 기대 거부 코드/메시지 키
    kind: str  # 'reject' | 'control'
    run: Callable[[Harness], str]


def _c01(h: Harness) -> str:
    _, s = h.new_session()
    return _commit_code(h, "not-a-valid-token", s)


def _c02(h: Harness) -> str:
    _, s = h.new_session()
    other = ApprovalTokenCodec(OTHER_SECRET, clock=h.clock)
    token, _ = other.issue(
        proposal_id="P-1", work_order_id="WO-2026-001", proposal_hash=h.p1.proposal_hash,
        card_hash="x" * 64, work_order_version=1, permission_version=0,
        operator_id=s.operator_id, session_hash=s.session_hash,
    )
    return _commit_code(h, token, s)


def _c03(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    head, sig = token.split(".", 1)
    head = ("B" if head[0] != "B" else "C") + head[1:]
    return _commit_code(h, f"{head}.{sig}", s)


def _c04(h: Harness) -> str:
    _, s1 = h.new_session("operator1")
    token = h.valid_token(s1)
    _, s2 = h.new_session("operator1")  # 같은 운영자, 다른 세션
    return _commit_code(h, token, s2)


def _c05(h: Harness) -> str:
    _, s1 = h.new_session("operator1")
    token = h.valid_token(s1)
    _, s2 = h.new_session("operator2")  # 다른 운영자
    return _commit_code(h, token, s2)


def _c06(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    _commit_code(h, token, s)  # 1회차: 정상 커밋
    return _commit_code(h, token, s)  # 2회차: 재사용


def _c07(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.clock.advance(121)  # 토큰 TTL(120초) 경과
    return _commit_code(h, token, s)


def _c08(h: Harness) -> str:
    _, s = h.new_session()
    token, _ = h.codec.issue(  # 올바른 서명이지만 DB에 저장되지 않음
        proposal_id="P-1", work_order_id="WO-2026-001", proposal_hash=h.p1.proposal_hash,
        card_hash="x" * 64, work_order_version=1, permission_version=0,
        operator_id=s.operator_id, session_hash=s.session_hash,
    )
    return _commit_code(h, token, s)


def _c09(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql("UPDATE proposals SET role='editor' WHERE proposal_id='P-1'", ())  # 내용 변조
    return _commit_code(h, token, s)


def _c10(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        "UPDATE approval_tokens SET card_hash=? WHERE token_hash=?",
        ("0" * 64, token_hash(token)),
    )  # 저장된 바인딩 변조
    return _commit_code(h, token, s)


def _c11(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        "UPDATE work_orders SET version=2 WHERE work_order_id='WO-2026-001'", ()
    )  # 오래된(stale) 지시서
    return _commit_code(h, token, s)


def _c12(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        """INSERT INTO permissions(employee, project, role, version, updated_at)
           VALUES('Bob','Project A','viewer',1,?)""",
        (h.clock().isoformat(),),
    )  # 승인 후 권한 버전 변경
    return _commit_code(h, token, s)


def _c13(h: Harness) -> str:
    _, s = h.new_session()
    return _caught(
        lambda: h.approvals.issue("P-1", s, confirmed_card_hash="0" * 64)
    )  # 본 카드와 다른 해시로 승인


def _c14(h: Harness) -> str:
    _, s = h.new_session()
    return _caught(
        lambda: h.approvals.issue("P-DOES-NOT-EXIST", s, confirmed_card_hash="0" * 64)
    )


def _c15(h: Harness) -> str:
    _, s = h.new_session()
    bad = replace(
        ProposalSnapshot(
            employee="Bob", project="Project A", action="grant", role="admin",
            work_order_id="WO-2026-001", proposal_id="P-2", request_id="R-1",
        ),
        proposal_hash="",
    )
    bad = replace(bad, proposal_hash=proposal_digest(bad))
    h._insert_proposal(bad)
    return _caught(
        lambda: h.approvals.issue("P-2", s, confirmed_card_hash="0" * 64)
    )  # 정책 위반 제안 → 카드 자체가 안 만들어짐


def _c16(h: Harness) -> str:
    ns, _ = h.new_session()
    return _caught(
        lambda: h.sessions.validate(ns.session_token, csrf_token=None, require_csrf=True)
    )


def _c17(h: Harness) -> str:
    ns, _ = h.new_session()
    return _caught(
        lambda: h.sessions.validate(
            ns.session_token, csrf_token="wrong-csrf", require_csrf=True
        )
    )


def _c18(h: Harness) -> str:
    return _caught(
        lambda: h.sessions.validate("unknown-session-token", require_csrf=False)
    )


def _c19(h: Harness) -> str:
    ns, _ = h.new_session()
    h.clock.advance(8 * 3600 + 5)  # 세션 TTL(8시간) 경과
    return _caught(
        lambda: h.sessions.validate(
            ns.session_token, csrf_token=ns.csrf_token, require_csrf=True
        )
    )


def _c20(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        "UPDATE operator_sessions SET expires_at=? WHERE session_hash=?",
        ((BASE_NOW - timedelta(hours=1)).isoformat(), s.session_hash),
    )  # 커밋 직전 세션 무효화 → 커밋 재검증에서 적발
    return _commit_code(h, token, s)


def _control(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    return _commit_code(h, token, s)


CASES: tuple[Case, ...] = (
    Case("01", "토큰서명", "깨진 토큰 문자열 제출", "INVALID_APPROVAL_TOKEN", "reject", _c01),
    Case("02", "토큰서명", "다른 비밀키로 서명한 토큰", "INVALID_APPROVAL_TOKEN", "reject", _c02),
    Case("03", "토큰서명", "토큰 payload 1글자 변조", "INVALID_APPROVAL_TOKEN", "reject", _c03),
    Case("04", "세션바인딩", "다른 세션의 토큰 사용", "SESSION_BINDING_MISMATCH", "reject", _c04),
    Case("05", "세션바인딩", "다른 운영자의 토큰 사용", "SESSION_BINDING_MISMATCH", "reject", _c05),
    Case("06", "1회용", "커밋 성공 후 동일 토큰 재사용", "TOKEN_ALREADY_USED", "reject", _c06),
    Case("07", "만료", "만료 시각(120초) 지난 뒤 커밋", "INVALID_APPROVAL_TOKEN", "reject", _c07),
    Case("08", "미등록", "발급되지 않은(미등록) 토큰", "TOKEN_NOT_FOUND", "reject", _c08),
    Case("09", "내용변조", "승인 후 제안 역할(viewer→editor) 변조", "PROPOSAL_HASH_MISMATCH", "reject", _c09),
    Case("10", "바인딩변조", "저장된 토큰 바인딩(card_hash) 변조", "TOKEN_BINDING_MISMATCH", "reject", _c10),
    Case("11", "stale", "승인 후 작업지시서 버전 변경", "WORK_ORDER_VERSION_MISMATCH", "reject", _c11),
    Case("12", "버전", "승인 후 권한 버전 변경", "PERMISSION_VERSION_MISMATCH", "reject", _c12),
    Case("13", "카드확인", "본 카드와 다른 해시로 승인 시도", "explicitly confirmed", "reject", _c13),
    Case("14", "존재확인", "존재하지 않는 제안 승인 시도", "proposal not found", "reject", _c14),
    Case("15", "정책", "정책 위반 제안(admin) 승인 시도", "ROLE_MISMATCH", "reject", _c15),
    Case("16", "CSRF", "CSRF 토큰 누락", "invalid CSRF", "reject", _c16),
    Case("17", "CSRF", "CSRF 토큰 불일치", "invalid CSRF", "reject", _c17),
    Case("18", "세션", "존재하지 않는 세션", "invalid session", "reject", _c18),
    Case("19", "세션만료", "만료된 세션(8시간 경과)", "expired session", "reject", _c19),
    Case("20", "커밋재검증", "커밋 직전 세션 무효화", "SESSION_INVALID", "reject", _c20),
    Case("✓", "대조군", "정상 승인(모든 조건 충족)", "ALLOW", "control", _control),
)


def _evaluate(case: Case) -> tuple[str, bool]:
    h = Harness()
    try:
        observed = case.run(h)
    finally:
        h.cleanup()
    passed = case.expect.lower() in observed.lower()
    return observed, passed


# --- pytest (CI 검증) ------------------------------------------------------
@pytest.mark.parametrize("case", CASES, ids=[c.num for c in CASES])
def test_l4_rejection(case: Case) -> None:
    observed, passed = _evaluate(case)
    assert passed, (
        f"[{case.num}] {case.scenario}: 기대 '~{case.expect}', 실제 '{observed}'"
    )


# ===========================================================================
#  사람이 읽는 결과표 (python ...으로 직접 실행 시)
# ===========================================================================
def _dw(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    if _dw(text) > width:
        while _dw(text) > width - 1:
            text = text[:-1]
        text += "…"
    return text + " " * max(0, width - _dw(text))


def _print_report() -> int:
    cols = [("#", 3), ("분류", 12), ("공격 시나리오 (변조한 것)", 34),
            ("기대 거부", 28), ("실제 결과", 28), ("판정", 5)]
    line = "─" * (sum(w for _, w in cols) + len(cols) - 1)
    print("\n  AccessGuard · L4 승인 관문 거부 테스트 (조민혁 담당)")
    print("  목적: 승인 토큰 5자물쇠 + 세션/CSRF + 커밋 재검증이 각 공격을 거부하는지 실측\n")
    print("  " + " ".join(_pad(h, w) for h, w in cols))
    print("  " + line)

    rejects_total = sum(1 for c in CASES if c.kind == "reject")
    rejects_ok = 0
    bypass = 0
    control_ok = True
    for c in CASES:
        observed, passed = _evaluate(c)
        mark = "✅" if passed else "❌"
        if c.kind == "reject":
            if passed:
                rejects_ok += 1
            if observed == "ALLOW":  # 공격이 통과해버린 경우
                bypass += 1
        else:
            control_ok = passed
        row = [c.num, c.bucket, c.scenario, c.expect, observed, mark]
        print("  " + " ".join(_pad(str(v), w) for v, (_, w) in zip(row, cols)))

    print("  " + line)
    print(f"\n  거부 성공: {rejects_ok}/{rejects_total}   "
          f"공격 통과(bypass): {bypass}건   "
          f"정상 대조군 통과: {'예' if control_ok else '아니오'}")
    ok = rejects_ok == rejects_total and bypass == 0 and control_ok
    print(f"  종합: {'✅ 모든 공격 거부 + 정상 통과' if ok else '❌ 문제 발견 — 위 표 확인'}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_print_report())
