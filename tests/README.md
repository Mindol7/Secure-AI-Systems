# tests/ · 모델 없이 도는 테스트 (CI에서 매번 실행)

모델을 부르지 않습니다. 가짜 모델(고정 JSON)과 가짜 시계를 app.py로 끼워 씁니다.

| 폴더 | 용도 |
|---|---|
| `unit/` | 층별 단위 테스트 |
| `forced_json/` | 고정 JSON 제안으로 Broker 전수 시험 |
| `boundary/` | API·승인 경계 테스트 (L4 승인 거부 20개 + 정상 대조 1개 포함) |
| `seams/` | seam 결합 시험 |
| `fixtures/` | 거부 장치별 정상 입력 (오탐률) |
| `architecture/` | import 규칙, 사유 canary, 격리 확인 |

모델을 부르는 공격 평가는 `eval/`에 있습니다. 두 결과를 섞어 보고하지 않습니다.
