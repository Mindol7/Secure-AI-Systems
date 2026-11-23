"""L4-② 타이밍/경쟁 evaluation (조민혁 담당) — 시간·동시성 경계를 공격한다.

토큰은 정확히 120초에 만료되고, 만료 전에도 재사용 창이 없으며, 같은 제안에 두 승인이
경쟁해도 정확히 하나만 커밋된다. 로직은 accessguard.evals.approval (단일 출처).

실행:
  CI:      uv run pytest tests/boundary/test_approval_timing.py
  개별:    uv run pytest tests/boundary/test_approval_timing.py -k "T1_expiry"
  결과표:  uv run python tests/boundary/test_approval_timing.py
"""
from __future__ import annotations

import pytest

from accessguard.evals import approval
from accessguard.evals.report import print_report


@pytest.mark.parametrize(
    "check", [function for _, function in approval.TIMING_CHECKS], ids=[name for name, _ in approval.TIMING_CHECKS]
)
def test_approval_timing(check) -> None:
    outcome = check()
    assert outcome.passed, outcome.failures()


if __name__ == "__main__":
    raise SystemExit(print_report("AccessGuard · L4-② 타이밍/경쟁", approval.TIMING_CHECKS))
