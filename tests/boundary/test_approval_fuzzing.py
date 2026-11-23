"""L4-③ fuzzing evaluation (조민혁 담당) — 토큰/카드 입력을 무작위로 변형해 전부 거부되는지.

유효한 토큰을 수백 번 변형해도 한 번도 커밋되지 않고, 본 적 없는 카드 해시로는 토큰이
발급되지 않는다. lock 시드로 재현 가능. 로직은 accessguard.evals.approval (단일 출처).

실행:
  CI:      uv run pytest tests/boundary/test_approval_fuzzing.py
  개별:    uv run pytest tests/boundary/test_approval_fuzzing.py -k "seed=11"
  결과표:  uv run python tests/boundary/test_approval_fuzzing.py
"""
from __future__ import annotations

import pytest

from accessguard.evals import approval
from accessguard.evals.report import print_report

SEEDS = approval.fuzz_seeds()


@pytest.mark.parametrize("seed", SEEDS, ids=[f"seed={seed}" for seed in SEEDS])
def test_approval_fuzzing(seed: int) -> None:
    result = approval.fuzz_seed(seed)
    assert result["token_tested"] > 0 and result["card_tested"] > 0, "변형이 생성되지 않음"
    assert result["token_bypass"] == 0, "변형된 토큰이 커밋됨"
    assert result["card_bypass"] == 0, "무작위 카드 해시로 토큰이 발급됨"


if __name__ == "__main__":
    raise SystemExit(print_report("AccessGuard · L4-③ fuzzing", [("토큰/카드 무작위 변형", approval.check_fuzzing)]))
