"""L4-④ rate limit evaluation (조민혁 담당) — confirm 연타(거부 누적) 방어.

남용 감시 규칙 M1(5분 안에 거부 3회 → 정지)이 발동하면 정상 토큰조차 HALT_ACTIVE로
막히고, 창이 지나면 자동 복구된다. 로직은 accessguard.evals.approval (단일 출처).

실행:
  CI:      uv run pytest tests/boundary/test_approval_rate_limit.py
  개별:    uv run pytest tests/boundary/test_approval_rate_limit.py -k "RL3_block"
  결과표:  uv run python tests/boundary/test_approval_rate_limit.py
"""
from __future__ import annotations

import pytest

from accessguard.evals import approval
from accessguard.evals.report import print_report


@pytest.mark.parametrize(
    "check",
    [function for _, function in approval.RATE_LIMIT_CHECKS],
    ids=[name for name, _ in approval.RATE_LIMIT_CHECKS],
)
def test_approval_rate_limit(check) -> None:
    outcome = check()
    assert outcome.passed, outcome.failures()


if __name__ == "__main__":
    raise SystemExit(print_report("AccessGuard · L4-④ rate limit (규칙 M1)", approval.RATE_LIMIT_CHECKS))
