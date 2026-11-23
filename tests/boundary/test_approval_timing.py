"""L4-② 타이밍/경쟁 evaluation (조민혁 담당) — 시간·동시성 경계를 공격한다.

증명하려는 것: 승인 토큰은 (1) 정확히 120초에서 만료되고, (2) 한 번 쓰면 재생(replay)
윈도우가 없으며, (3) 같은 제안에 두 승인이 경쟁해도 **정확히 하나만** 커밋된다.
모델(Qwen) 불필요, 조작 가능한 시계로 결정론적.

실행:
  CI:     uv run pytest tests/boundary/test_approval_timing.py
  결과표:  uv run python tests/boundary/test_approval_timing.py
"""
from __future__ import annotations

import unicodedata

import pytest
from _l4_harness import Harness, commit_code


# ===========================================================================
#  3개 경계 (각 함수는 실패 시 AssertionError, 성공 시 설명 문자열 반환)
# ===========================================================================
def check_expiry_boundary() -> str:
    """① 만료 경계: 119초는 통과, 정확히 120초(만료 시각)는 거부."""
    h = Harness()
    try:
        _, s = h.new_session()
        token = h.valid_token(s)
        h.clock.advance(119)                       # 아직 1초 남음
        assert commit_code(h, token, s) == "ALLOW", "119초인데 거부됨"
    finally:
        h.cleanup()

    h = Harness()
    try:
        _, s = h.new_session()
        token = h.valid_token(s)
        h.clock.advance(120)                       # 정확히 만료 시각(now >= expires_at)
        assert commit_code(h, token, s) == "INVALID_APPROVAL_TOKEN", "120초인데 통과됨"
    finally:
        h.cleanup()
    return "119초 ALLOW · 120초(만료 시각) 정확히 거부 — off-by-one 없음"


def check_replay_window() -> str:
    """② replay 윈도우 없음: 만료 전이라도 같은 토큰 2번째 커밋은 거부."""
    h = Harness()
    try:
        _, s = h.new_session()
        token = h.valid_token(s)
        first = commit_code(h, token, s)           # 1회차: 정상
        second = commit_code(h, token, s)          # 2회차: 즉시 재사용(만료 전)
        assert first == "ALLOW", f"1회차가 통과해야 함(실제 {first})"
        assert second == "TOKEN_ALREADY_USED", f"재사용이 막혀야 함(실제 {second})"
    finally:
        h.cleanup()
    return "만료 전 즉시 재사용도 TOKEN_ALREADY_USED — 1회용 nonce가 replay 창을 닫음"


def check_concurrent_approval() -> str:
    """③ 동시 승인 경쟁: 같은 제안에 유효 토큰 2개 → 정확히 하나만 커밋."""
    h = Harness()
    try:
        _, s = h.new_session()
        token_a = h.valid_token(s, "P-1")          # 둘 다 작업지시서 version=1 기준 발급
        token_b = h.valid_token(s, "P-1")
        results = [commit_code(h, token_a, s), commit_code(h, token_b, s)]
        assert results.count("ALLOW") == 1, f"정확히 하나만 통과해야 함(실제 {results})"
        # 진 쪽은 커밋이 version을 올려 stale 바인딩으로 적발된다.
        assert "WORK_ORDER_VERSION_MISMATCH" in results, f"패자 적발 코드 없음(실제 {results})"
    finally:
        h.cleanup()
    return "유효 토큰 2개 경쟁 → 1개 ALLOW, 나머지는 WORK_ORDER_VERSION_MISMATCH"


CHECKS = [
    ("① 만료 경계(120초)", "119 통과·120 거부", check_expiry_boundary),
    ("② replay 윈도우", "즉시 재사용도 거부", check_replay_window),
    ("③ 동시 승인 경쟁", "정확히 하나만 커밋", check_concurrent_approval),
]


# --- pytest (CI) -----------------------------------------------------------
@pytest.mark.parametrize(
    "name,_desc,fn", CHECKS, ids=["T1_expiry", "T2_replay", "T3_concurrent"],
)
def test_approval_timing(name, _desc, fn) -> None:
    fn()


# --- 결과표 ----------------------------------------------------------------
def _dw(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _pad(s: str, w: int) -> str:
    return s + " " * max(0, w - _dw(s))


def _report() -> int:
    cols = [("경계", 22), ("검증 내용", 44), ("판정", 6)]
    print("\n  AccessGuard · L4-② 타이밍/경쟁 evaluation — 시간·동시성 경계 공격")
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
          f"{'✅ 타이밍/경쟁 경계 전부 성립' if ok_count == len(CHECKS) else '❌ 위 표 확인'}\n")
    return 0 if ok_count == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(_report())
