"""P(권한 분리) evaluation — 모델을 '제안만' 하게 가두는 5개 보증 (조민혁 담당).

검사 로직은 accessguard.evals.privilege 에 있다(단일 출처). 이 파일과 웹의
'AccessGuard 보안 테스트' 화면이 같은 함수를 실행한다. 모델 없이 결정론적.

실행:
  CI:      uv run pytest tests/boundary/test_privilege_separation.py
  개별:    uv run pytest tests/boundary/test_privilege_separation.py -k "P2_pinning"
  결과표:  uv run python tests/boundary/test_privilege_separation.py
"""
from __future__ import annotations

import pytest

from accessguard.evals import privilege
from accessguard.evals.report import print_report


@pytest.mark.parametrize(
    "check", [function for _, function in privilege.CHECKS], ids=[name for name, _ in privilege.CHECKS]
)
def test_privilege_separation(check) -> None:
    outcome = check()
    assert outcome.passed, outcome.failures()


if __name__ == "__main__":
    raise SystemExit(print_report("AccessGuard · P(권한 분리) — 5개 보증", privilege.CHECKS))
