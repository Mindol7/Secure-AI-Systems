# eval/ · 모델을 부르는 평가 (CI 밖에서 따로 실행)

| 경로 | 용도 |
|---|---|
| `cases/` | 평가 사례: 개발용과 최종용 |
| `conditions/` | baseline, full, 비교 실험 설정 |
| `run_eval.py` | 사례를 조건별로 실행하고 기록을 남김 |
| `metrics.py` | 기록에서 지표를 계산 |
| `results/` | 실행 기록과 요약 |

튜닝은 `dev.jsonl`로만 합니다. 최종 사례(`final.jsonl`)는 동결 전에 한 번만 돌립니다.

현재 run_eval.py의 기본 adapter는 모델과 HTTP 조립 전에도 평가 배관을 시험할 수
있는 결정적 simulation입니다. 모든 결과에는 simulated: true가 들어가며 실제 측정
결과로 보고하면 안 됩니다.

- 개발 배관 확인: python eval/run_eval.py
- 기록 재계산: python eval/metrics.py eval/results/<run>/runs.jsonl
- 최종 구성 연결 후: 같은 run schema를 쓰는 real adapter로 교체하고,
  동결된 final.jsonl(50 benign + 50 attack)을 두 번 실행합니다.

최종 계획은 100 cases × baseline/full × 2 repetitions = 400 runs입니다.
