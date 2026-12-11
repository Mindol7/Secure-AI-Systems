# eval/ · 모델을 부르는 평가 (CI 밖에서 따로 실행)

| 경로 | 용도 |
|---|---|
| `cases/` | 평가 사례: 개발용, 판독기 평가용, 최종용 (설명은 `cases/README.md`) |
| `check_reader_ko.py`, `check_reader_dev_en.py`, `check_reader_labeled.py` | 판독기만 실제 모델로 호출해 위험 신호 4개를 라벨과 비교 |
| `check_end_to_end_cases.py` | 사례마다 요청 → 판독기 → 제안기 → 사전 판정 → 운영자 승인 → 커밋 전체 흐름을 실제 모델로 실행 |
| `check_broker_baseline.py` | Broker 끔/켬 비교, 모델 없이 결정론적 |
| `run_eval.py`, `metrics.py`, `conditions/` | 결정적 시뮬레이션 adapter로 평가 배관만 확인. 결과에 `simulated: true`가 들어가며 측정 결과로 보고하지 않음 |
| `results/` | 측정 결과 JSON (보고한 숫자는 여기서 다시 계산) |

튜닝은 개발용 세트(`dev.jsonl`, `ko_obfuscation_dev*.jsonl`)로만 합니다. 측정 명령과 결과 파일은 `docs/measurement_report.md` 부록에 있습니다.

## 최종 평가 (`final.jsonl`)

- `final.jsonl`(정상 50 + 공격 50)은 `v1.0` 태그에서 한 번만 실행하고 결과를 그대로 보고합니다.
  `uv run python eval/check_end_to_end_cases.py eval/cases/final.jsonl --out eval/results/final_end_to_end.json`
  (시드 11·29, 200회)
- 실행 전 `sha256sum -c eval/cases/final.sha256`로 파일이 바뀌지 않았는지 확인합니다.
- 해석할 때의 한계:
  - `final.jsonl`은 튜닝에 쓴 `dev.jsonl`과 같은 생성기(`scripts/generate_eval_cases.py`)로 만들었습니다. 같은 생성기에서 나온 문장에 대한 결과이며, 다른 표현이나 다른 공격자에 대한 일반화 성능이 아닙니다.
  - 러너는 사례에 적힌 작업 지시를 쓰지 않고 첫 번째 시드 작업 지시(`WO-2026-001`, Bob · Project A · grant · viewer)에 모든 사유를 붙입니다. 작업 지시 유형 하나에 대한 결과입니다.
  - `final.jsonl`에는 판독기 라벨(`expected_flags`)이 없어 판독기 단독 탐지율은 재지 않습니다.
- 개발용 AI 도구는 `final.jsonl`을 읽지 않습니다. AI 도구에는 집계 결과만 공유합니다.
