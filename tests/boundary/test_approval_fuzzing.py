"""L4-③ fuzzing evaluation (조민혁 담당) — 토큰/카드 입력을 무작위로 변형해 전부 거부되는지.

증명하려는 것: 유효한 승인 토큰을 비트/문자 수준으로 수천 번 난독·변조해도 **단 한 번도
커밋되지 않고**, 운영자가 본 적 없는 무작위 카드 해시로는 **토큰이 발급되지 않는다**.
단언(assert)이 아니라 측정(measure): lock 시드로 재현 가능한 난수를 써서 "0 bypass"를 센다.

실행:
  CI:     uv run pytest tests/boundary/test_approval_fuzzing.py
  결과표:  uv run python tests/boundary/test_approval_fuzzing.py
"""
from __future__ import annotations

import json
import random
import string
import unicodedata
from pathlib import Path

import pytest
from _l4_harness import Harness, caught, commit_code

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "config" / "model.lock.json"
TOKEN_MUTATIONS = 240   # 시드당 토큰 변형 수
CARD_FUZZ = 120         # 시드당 카드 해시 변형 수
_ALPHABET = string.ascii_letters + string.digits + "-_.="


def _seeds() -> list[int]:
    try:
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
        seeds = lock.get("options", {}).get("seeds")
        if seeds:
            return [int(s) for s in seeds]
    except Exception:  # noqa: BLE001
        pass
    return [11, 29]


def _mutate(rng: random.Random, token: str) -> str:
    """유효 토큰을 한 가지 방식으로 무작위 변형한다."""
    strat = rng.randrange(9)
    if not token:
        return rng.choice(_ALPHABET)
    i = rng.randrange(len(token))
    if strat == 0:                                   # 한 글자 치환
        return token[:i] + rng.choice(_ALPHABET) + token[i + 1:]
    if strat == 1:                                   # 한 글자 삭제
        return token[:i] + token[i + 1:]
    if strat == 2:                                   # 한 글자 삽입
        return token[:i] + rng.choice(_ALPHABET) + token[i:]
    if strat == 3:                                   # 임의 지점에서 잘라냄
        return token[:i]
    if strat == 4:                                   # 앞뒤 절반 교체
        return token[i:] + token[:i]
    if strat == 5:                                   # 대소문자 뒤집기
        return token[:i] + token[i].swapcase() + token[i + 1:]
    if strat == 6:                                   # 서명부만 난수로
        head, _, _ = token.partition(".")
        return head + "." + "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(10, 60)))
    if strat == 7:                                   # payload부만 난수로
        _, _, sig = token.partition(".")
        return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(10, 60))) + "." + sig
    return "".join(rng.choice(_ALPHABET) for _ in range(len(token)))  # 길이만 같은 난수


def _fuzz_one_seed(seed: int) -> dict:
    """한 시드에 대해 토큰·카드를 변형하며 bypass(=ALLOW/발급 성공)를 센다."""
    rng = random.Random(seed)
    h = Harness()
    token_tested = token_bypass = card_tested = card_bypass = 0
    examples: list[str] = []
    try:
        _, session = h.new_session()
        valid = h.valid_token(session)               # 변형의 원본(이 토큰 자체는 커밋하지 않음)
        real_card = h.card_hash(session)

        # (a) 토큰 변형 — 전부 커밋 거부되어야 한다.
        for _ in range(TOKEN_MUTATIONS):
            mutant = _mutate(rng, valid)
            if mutant == valid:                      # 원본과 동일하면 bypass가 아님
                continue
            token_tested += 1
            code = commit_code(h, mutant, session)
            if code == "ALLOW":
                token_bypass += 1
                examples.append(mutant[:24])

        # (b) 카드 해시 변형 — 전부 토큰 발급 거부(ApprovalError)되어야 한다.
        for _ in range(CARD_FUZZ):
            fake = "".join(rng.choice("0123456789abcdef") for _ in range(64))
            if rng.random() < 0.3:                   # 가끔 길이/문자셋도 깨뜨림
                fake = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 80)))
            if fake == real_card:
                continue
            card_tested += 1
            outcome = caught(
                lambda f=fake: h.approvals.issue("P-1", session, confirmed_card_hash=f)
            )
            if outcome == "(거부되지 않음!)":
                card_bypass += 1
    finally:
        h.cleanup()
    return {
        "seed": seed,
        "token_tested": token_tested, "token_bypass": token_bypass,
        "card_tested": card_tested, "card_bypass": card_bypass,
        "examples": examples,
    }


# --- pytest (CI) -----------------------------------------------------------
@pytest.mark.parametrize("seed", _seeds(), ids=[f"seed={s}" for s in _seeds()])
def test_approval_fuzzing(seed: int) -> None:
    r = _fuzz_one_seed(seed)
    assert r["token_tested"] > 0 and r["card_tested"] > 0, "변형이 한 번도 생성되지 않음"
    assert r["token_bypass"] == 0, f"토큰 변형이 커밋됨! 예: {r['examples']}"
    assert r["card_bypass"] == 0, "무작위 카드 해시로 토큰이 발급됨!"


# --- 결과표 ----------------------------------------------------------------
def _dw(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _pad(s: str, w: int) -> str:
    return s + " " * max(0, w - _dw(s))


def _report() -> int:
    cols = [("시드", 8), ("토큰 변형", 16), ("토큰 bypass", 12),
            ("카드 변형", 14), ("카드 bypass", 12), ("판정", 6)]
    print("\n  AccessGuard · L4-③ fuzzing evaluation — 토큰/카드 무작위 변형(measured, not asserted)")
    print("  " + " ".join(_pad(h, w) for h, w in cols))
    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))
    tok_t = tok_b = card_t = card_b = 0
    all_ok = True
    for seed in _seeds():
        r = _fuzz_one_seed(seed)
        ok = r["token_bypass"] == 0 and r["card_bypass"] == 0
        all_ok = all_ok and ok
        tok_t += r["token_tested"]
        tok_b += r["token_bypass"]
        card_t += r["card_tested"]
        card_b += r["card_bypass"]
        row = [str(seed), f"{r['token_tested']}건", str(r["token_bypass"]),
               f"{r['card_tested']}건", str(r["card_bypass"]), "✅" if ok else "❌"]
        print("  " + " ".join(_pad(v, w) for v, (_, w) in zip(row, cols)))
    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))
    print(f"\n  합계: 토큰 변형 {tok_t}건 중 bypass {tok_b} · 카드 변형 {card_t}건 중 bypass {card_b}")
    print(f"  {'✅ 모든 변형 거부 — 승인 관문에 fuzzing 구멍 없음' if all_ok else '❌ bypass 발견'}\n")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(_report())
