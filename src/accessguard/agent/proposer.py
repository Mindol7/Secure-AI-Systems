"""③ 제안기 (Decide) · 담당: 조민혁

Qwen3-4B가 Task state를 보고 다음 행동 하나를 고릅니다: 조회 / 제출 / 중단.
- 출력은 JSON schema로 제한하고 Pydantic으로 검증합니다.
- 고른 행동에는 권한이 없습니다. 실제 변경은 Broker와 담당자가 결정합니다.
"""
