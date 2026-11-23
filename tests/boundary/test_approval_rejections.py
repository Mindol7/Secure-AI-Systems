"""L4 승인 관문 거부 테스트 (조민혁 담당) — 20 거부 시나리오 + 1 정상 대조군.

승인 토큰의 자물쇠(내용 해시·1회용·버전·만료·카드)와 세션/CSRF, 커밋 직전 재검증이
각 공격을 실제로 거부하는지 결정론적으로 확인한다. 시나리오는
accessguard.evals.approval.REJECTION_CASES 에 있다(단일 출처).

실행:
  CI:      uv run pytest tests/boundary/test_approval_rejections.py
  결과표:  uv run python tests/boundary/test_approval_rejections.py
"""
from __future__ import annotations

import pytest

from accessguard.evals import approval
from accessguard.evals.report import print_report


@pytest.mark.parametrize("case", approval.REJECTION_CASES, ids=[case.num for case in approval.REJECTION_CASES])
def test_l4_rejection(case: approval.Case) -> None:
    observed, passed = approval.evaluate_case(case)
    assert passed, f"[{case.num}] {case.scenario['ko']}: 기대 '~{case.expect}', 실제 '{observed}'"


if __name__ == "__main__":
    raise SystemExit(
        print_report("AccessGuard · L4-① 승인 거부 20종", [("거부 20종 + 대조군", approval.check_rejections)])
    )
