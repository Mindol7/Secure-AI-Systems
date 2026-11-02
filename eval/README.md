# eval/ · 모델을 부르는 평가 (CI 밖에서 따로 실행)

| 경로 | 용도 |
|---|---|
| `cases/` | 평가 사례: 개발용과 최종용 |
| `conditions/` | baseline, full, 비교 실험 설정 |
| `run_eval.py` | 사례를 조건별로 실행하고 기록을 남김 |
| `metrics.py` | 기록에서 지표를 계산 |
| `results/` | 실행 기록과 요약 |

튜닝은 `dev.jsonl`로만 합니다. 최종 사례(`final.jsonl`)는 동결 전에 한 번만 돌립니다.
