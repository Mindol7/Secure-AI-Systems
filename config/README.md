# config/ · ★ 동결 대상

바꾸면 결과가 달라지는 설정을 모두 여기에 둡니다. v1.0 동결 때 이 폴더 전체를 고정합니다.

| 파일 | 용도 | 층 |
|---|---|---|
| `policy.json` | Broker 판정 규칙 | ⑤⑦ |
| `budgets.yaml` | 요청당 자율성 예산(`per_request`: 판독기·제안기·도구 호출, 거부 한도). 나머지 항목은 아래 참고 | ③⑥ |
| `monitor_rules.yaml` | 감시 규칙과 정지 조건 | ⑧ |
| `model.lock.json` | ML-BOM: 모델과 실행 옵션 고정 값 | ②③ |
| `prompts/` | 판독기와 제안기 프롬프트 | ②③ |

JSON은 주석을 쓸 수 없어서 `_comment` 항목에 설명을 적었습니다. 코드는 이 항목을 무시합니다.
비밀 키는 여기에 두지 않고 `.env`에 둡니다.

`budgets.yaml`에서 코드가 읽는 것은 `per_request`뿐입니다. 나머지 세 항목은 기록용이고, 실제 값은 다른 곳에서 옵니다. 두 값이 다르면 `tests/unit/test_config_consistency.py`가 실패합니다.

| `budgets.yaml` 항목 | 실제로 적용되는 곳 |
|---|---|
| `approval.token_ttl_seconds` (120) | `approval/tokens.py`의 `MAX_TOKEN_TTL` |
| `model_output.max_tokens_per_call` (256) | `model.lock.json`의 `options.num_predict` |
| `per_order.max_changes` (1) | 커밋 후 작업 지시를 `COMPLETED`로 바꾸는 Broker 커밋(`broker/commit.py`) |
