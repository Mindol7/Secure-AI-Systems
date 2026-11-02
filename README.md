# AccessGuard

IT 헬프데스크 담당자를 위한 권한 변경 agent입니다. 로컬 Qwen3-4B가 승인된 작업 지시를 보고 권한 변경 하나를 제안하고, 실제 변경은 결정적 코드(Broker)와 담당자만 결정합니다.

![AccessGuard architecture](assets/AccessGuard_architecture.png)

> 지금은 뼈대만 있습니다. 각 파일과 폴더에는 용도를 적은 주석만 들어 있습니다.

## 폴더 안내

| 폴더 | 용도 |
|---|---|
| `config/` | ★ 동결 대상 설정: 정책, 예산, 감시 규칙, 모델 해시, 프롬프트 |
| `src/accessguard/` | 앱 코드. 층(①–⑧)마다 폴더 하나 |
| `tests/` | 모델 없이 도는 테스트 (CI) |
| `eval/` | 모델을 부르는 평가 (따로 실행) |
| `deploy/` | Lab 5 컨테이너 설정 |
| `scripts/` | 모델 검증, DB 초기화, 키 생성 같은 보조 스크립트 |
| `data/` | 로컬 SQLite 파일 (커밋 제외) |
| `docs/` | 위협 모델, ML-BOM, 위험 수용, 사고 대응, ROE, AI 사용 기록 |
| `paper/` | 최종 논문 |
| `assets/` | 그림 |

## 층과 폴더

| 층 | 이름 | 폴더·파일 |
|---|---|---|
| ① | 작업 지시 확인과 사유 정제 | `src/accessguard/input/` |
| ② | 격리된 사유 판독 | `agent/reader.py`, `agent/prompt_assembly.py`, `config/prompts/` |
| ③ | 제안기와 자율성 예산 | `agent/loop.py`, `proposer.py`, `state.py`, `budget.py` |
| ④ | 도구 | `agent/tools.py`, `agent/provenance.py`, `broker/tool_api.py` |
| ⑤ | Broker 사전 판정 | `broker/policy.py`, `broker/precheck.py`, `config/policy.json` |
| ⑥ | 운영자 승인 | `approval/`, `web/` |
| ⑦ | 재검사와 원자적 기록 | `broker/commit.py`, `store/` |
| ⑧ | 감사와 감시 | `audit/`, `monitor/` |
| 평가 기준 | 접근 확인 | `access/` |

## 실행 방법

작성 예정입니다. 깨끗한 컴퓨터에서 이 README만 보고 실행할 수 있어야 합니다 (채점 항목).

1. `uv sync` — 의존성 설치. 버전은 `uv lock`이 만드는 `uv.lock`에 고정됩니다
2. ...
