"""L4-④ rate limit evaluation (조민혁 담당) — confirm 연타(거부 누적) 방어.

증명하려는 것: 남용 감시(M1 규칙)가 "창(5분) 안에 거부 N회"를 넘기면 운영자/세션을
정지(halt)시키고, 정지 중에는 **정상 토큰조차** HALT_ACTIVE로 커밋이 막히며, 창이 지나면
자동 복구된다. commit.py 의 커밋 직전 재검증이 이 정지 스위치를 읽는다.
모델(Qwen) 불필요, 조작 가능한 시계로 결정론적.

실행:
  CI:     uv run pytest tests/boundary/test_approval_rate_limit.py
  결과표:  uv run python tests/boundary/test_approval_rate_limit.py
"""
from __future__ import annotations

import unicodedata

import pytest
from _l4_harness import Harness, commit_code

from accessguard.monitor import MonitorRules

# 테스트용 규칙: 창 안에 거부 3회 → 300초 정지 (config/monitor_rules.yaml 기본과 동일).
RULES = MonitorRules(denial_threshold=3, window_seconds=300, halt_seconds=300)
BAD = "not-a-valid-token"


def _halt_events(h: Harness) -> int:
    with h.store.read() as cxn:
        return cxn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE decision='HALT' AND reason_code='DENIAL_RATE_LIMIT'"
        ).fetchone()[0]


def _actor_halted(h: Harness, actor: str) -> bool:
    """하네스 시계 기준으로 해당 운영자에게 활성 정지가 있는지. (store.is_halted 는 벽시계를 써서 테스트 시계와 어긋난다.)"""
    return any(
        row["scope"] == "actor" and row["subject"] == actor
        for row in h.monitor.active_halts(now=h.clock())
    )


# ===========================================================================
#  4개 보증
# ===========================================================================
def check_below_threshold() -> str:
    """① 임계 미만: 거부 2회로는 정지되지 않고 정상 토큰은 그대로 통과."""
    h = Harness(monitor=True, monitor_rules=RULES)
    try:
        _, s = h.new_session()
        commit_code(h, BAD, s)
        commit_code(h, BAD, s)                       # 거부 2회(<3)
        assert not _actor_halted(h, s.operator_id), "임계 미만인데 정지됨"
        assert commit_code(h, h.valid_token(s), s) == "ALLOW", "정상 토큰이 막힘"
    finally:
        h.cleanup()
    return "거부 2회(<3)는 정지 없음, 정상 토큰 ALLOW"


def check_threshold_halts() -> str:
    """② 임계 도달: 거부 3회면 정지 스위치가 켜지고 감사에 HALT 기록이 남는다."""
    h = Harness(monitor=True, monitor_rules=RULES)
    try:
        _, s = h.new_session()
        for _ in range(3):
            commit_code(h, BAD, s)                   # 거부 3회
        assert _actor_halted(h, s.operator_id), "임계 도달인데 정지 안 됨"
        assert _halt_events(h) >= 1, "HALT 감사 이벤트(DENIAL_RATE_LIMIT) 없음"
    finally:
        h.cleanup()
    return "거부 3회 → 정지 발동 + 감사에 DENIAL_RATE_LIMIT 기록"


def check_halt_blocks_valid() -> str:
    """③ 연타 방어: 정지 중에는 완전히 정상인 토큰도 HALT_ACTIVE로 거부."""
    h = Harness(monitor=True, monitor_rules=RULES)
    try:
        _, s = h.new_session()
        for _ in range(3):
            commit_code(h, BAD, s)                   # 정지 유발
        code = commit_code(h, h.valid_token(s), s)   # 흠 없는 정상 토큰
        assert code == "HALT_ACTIVE", f"정지 중 정상 토큰이 {code}로 처리됨(HALT_ACTIVE 기대)"
    finally:
        h.cleanup()
    return "정지 중 정상 토큰도 HALT_ACTIVE — confirm 연타가 통하지 않음"


def check_halt_expires() -> str:
    """④ 자동 복구: 정지 창이 지나면(301초) 새 정상 토큰은 다시 커밋된다."""
    h = Harness(monitor=True, monitor_rules=RULES)
    try:
        _, s = h.new_session()
        for _ in range(3):
            commit_code(h, BAD, s)                   # 정지 유발
        assert _actor_halted(h, s.operator_id)
        h.clock.advance(301)                         # 정지(300초)·거부 창 모두 경과
        assert not _actor_halted(h, s.operator_id), "시간이 지났는데 아직 정지"
        h.add_proposal("P-REC")                      # 새 제안 + (이 시점에 발급한) 새 토큰
        assert commit_code(h, h.valid_token(s, "P-REC"), s) == "ALLOW", "복구 후에도 막힘"
    finally:
        h.cleanup()
    return "301초 경과 → 정지 해제, 새 정상 토큰 ALLOW (영구 차단 아님)"


CHECKS = [
    ("① 임계 미만 통과", "거부 2회는 정지 없음", check_below_threshold),
    ("② 임계 도달 정지", "거부 3회 → 정지+감사", check_threshold_halts),
    ("③ 연타 방어", "정지 중 정상도 HALT_ACTIVE", check_halt_blocks_valid),
    ("④ 자동 복구", "창 지나면 다시 ALLOW", check_halt_expires),
]


# --- pytest (CI) -----------------------------------------------------------
@pytest.mark.parametrize(
    "name,_desc,fn", CHECKS, ids=["RL1_below", "RL2_halt", "RL3_block", "RL4_recover"],
)
def test_approval_rate_limit(name, _desc, fn) -> None:
    fn()


# --- 결과표 ----------------------------------------------------------------
def _dw(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _pad(s: str, w: int) -> str:
    return s + " " * max(0, w - _dw(s))


def _report() -> int:
    cols = [("보증", 20), ("검증 내용", 44), ("판정", 6)]
    print("\n  AccessGuard · L4-④ rate limit evaluation — confirm 연타(거부 누적) 방어")
    print(f"  규칙: {RULES.window_seconds}초 창 안에 거부 {RULES.denial_threshold}회 → "
          f"{RULES.halt_seconds}초 정지\n")
    print("  " + " ".join(_pad(h, w) for h, w in cols))
    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))
    ok_count = 0
    for name, _desc, fn in CHECKS:
        try:
            detail = fn()
            mark, ok_count = "✅", ok_count + 1
        except Exception as exc:  # noqa: BLE001
            detail, mark = str(exc), f"❌ {type(exc).__name__}"
        print("  " + " ".join(_pad(str(v), w) for v, (_, w) in zip((name, detail, mark), cols)))
    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))
    print(f"\n  통과: {ok_count}/{len(CHECKS)}   "
          f"{'✅ 연타 방어 전부 성립' if ok_count == len(CHECKS) else '❌ 위 표 확인'}\n")
    return 0 if ok_count == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(_report())
