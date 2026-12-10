"""L1(입력 확인) evaluation — 신뢰 필드와 요청 글을 분리하는 5개 보증 (한주현 담당).

검사 로직은 accessguard.evals.input_boundary 에 있다(단일 출처). 이 파일과 웹의
'AccessGuard 보안 테스트' 화면이 같은 함수를 실행한다. 모델 없이 결정론적.
실제 모델이 필요한 L1-6(판독기 한국어 공격셋)·L1-7(영어 평가셋)은 웹 화면에서만 실행한다.

실행:
  CI:      uv run pytest tests/boundary/test_input_boundary.py
  개별:    uv run pytest tests/boundary/test_input_boundary.py -k "L1_2_envelope"
  결과표:  uv run python tests/boundary/test_input_boundary.py
"""

from __future__ import annotations

import pytest

from accessguard.evals import input_boundary
from accessguard.evals.report import print_report


@pytest.mark.parametrize(
    "check",
    [function for _, function in input_boundary.CHECKS],
    ids=[name for name, _ in input_boundary.CHECKS],
)
def test_input_boundary(check) -> None:
    outcome = check()
    assert outcome.passed, outcome.failures()


if __name__ == "__main__":
    raise SystemExit(print_report("AccessGuard · L1(입력 확인) — 5개 보증", input_boundary.CHECKS))
