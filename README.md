# AccessGuard

IT 헬프데스크 담당자를 위한 로컬 권한 변경 에이전트입니다. 승인된 작업 지시를
바탕으로 Qwen3 4B가 변경 하나를 **제안**하고, 실제 권한 변경은 운영자 확인과
결정적 Broker만 수행합니다. 모든 데이터는 합성 직원·프로젝트입니다.

![AccessGuard architecture](assets/AccessGuard_architecture.png)

## 보안 불변조건

- `reason_text`는 NFKC 정규화·500자 제한·data marking 후 격리된 판독기만 봅니다.
- `change_reason_code`는 신청자가 정해진 9개 값 중 하나를 고르는 사유 분류이며,
  검증되지 않은 신청자의 주장입니다. 운영자 화면에 그렇게 표시되고 요청 기록과
  커밋 감사 이벤트에 남지만, 모델에는 전달하지 않고 규칙 기반 검사에도 쓰지
  않습니다. 예외는 `PROJECT_COMPLETED`를 revoke 작업 지시에만 허용하는 거부 규칙
  하나입니다.
- 제안기는 원문 사유가 없는 typed task state만 봅니다.
- 모델의 도구는 직원 조회, 현재 역할 조회, read-only 사전 판정뿐입니다.
- Pydantic은 형식만 검사하며 권한을 승인하지 않습니다.
- 운영자는 고정 필드 승인 카드를 확인합니다. 토큰은 카드·제안·작업 지시 버전·
  권한 버전·운영자·세션에 묶이고 120초 안에 한 번만 사용할 수 있습니다.
- commit은 `BEGIN IMMEDIATE` 안에서 같은 정책을 다시 적용하고 권한·토큰·감사를
  한 트랜잭션으로 기록합니다.
- 감사 이벤트는 SHA-256 사슬로 연결되며 5분 안에 거부 3회면 해당 actor/session의
  commit을 일시 정지합니다.

세부 흐름과 TB1/TB2는 [아키텍처 문서](docs/architecture/README.md)를 참고하십시오.

## 빠른 실행

요구 사항은 WSL/Ubuntu, Python 3.12 이상, [uv](https://docs.astral.sh/uv/)입니다.
기본 `fake` 모드는 Ollama 없이 전체 권한 경계를 재현합니다.

```bash
cd /home/chk6085/class/Secure-AI-Systems
uv sync --locked
uv run python scripts/generate_secrets.py --output .env
set -a
source .env
set +a
uv run accessguard
```

브라우저에서 `http://127.0.0.1:8888`을 열면 역할 포털이 표시됩니다.

- `/request`: 신청자용 입력과 안전한 처리 상태 영수증
- `/operator`: 인증된 Help-desk 운영자의 제안 대기열·고정 승인 카드·commit 결과
- `/monitor`: 권한을 변경하지 않는 읽기 전용 관제
- `/security-tests`: 고정된 보안 평가 21종(입력 확인 7 · 권한 분리 5 · 실행 정책 5 · 확인 4)을 브라우저에서 실행

모든 화면의 상단 바에서 언어(KO/EN)와 밝기 모드(다크/라이트)를 바꿀 수 있습니다.

현재 데모의 `/monitor`는 채점·시연 편의를 위한 공개 read-only projection입니다.
운영 배포에서는 관리자 인증과 별도 접근 제어를 추가해야 합니다.

기본 운영자 ID는 `operator1`이며 비밀번호는 생성된 `.env`의
`ACCESSGUARD_OPERATOR_PASSWORD` 값입니다. 서버 종료는 실행 터미널에서
`Ctrl+C`입니다. 신청자 화면은 위험 플래그, 모델 JSON, 전체 trace, 승인 카드와
운영자 인증정보를 표시하거나 응답으로 받지 않습니다. 상세 개발용 실행·trace API는
`X-AccessGuard-Agent-Token` 헤더가 있어야 접근할 수 있으며, 헤더 값은
`ACCESSGUARD_AGENT_API_TOKEN` 환경 변수로 설정합니다.

`.env`를 만들지 않아도 합성 데모용 기본값으로 실행되지만 `/health`의
`development_secrets`가 `true`로 표시됩니다. 이 값은 네트워크 공개나 배포에
사용하면 안 됩니다.

### 웹 UI 언어 선택

기본값은 팀 협업용 한국어입니다. 제출·영문 시연에서는 `--lang en`을 사용하면
역할 포털, 신청자·운영자 화면, 관제 화면, 안전 테스트 콘솔과 브라우저에서 생성되는
상태 문구가 모두 영어로 표시됩니다. 이 인자는 데이터나 모델 설정을 바꾸지 않습니다.

```bash
# 기본 한국어 또는 명시적 한국어
uv run accessguard
uv run accessguard --lang ko

# 제출·영문 시연용
uv run accessguard --lang en

# 같은 설정을 환경 변수로 유지하는 방법
export ACCESSGUARD_UI_LANGUAGE=en
uv run accessguard
```

명령행의 `--lang` 값이 `ACCESSGUARD_UI_LANGUAGE`보다 우선합니다. 이 값은 서버의
**기본 언어**이며 `/health` 응답의 `ui_language`에서 확인할 수 있습니다.

서버를 다시 시작하지 않고도 상단 바의 `KO | EN`으로 브라우저별 언어를 바꿀 수
있습니다. 선택은 `?lang=ko|en` 질의로 전달되어 `accessguard_lang` 쿠키에 저장되고,
허용 목록(`ko`, `en`) 밖의 값은 무시됩니다. 쿠키는 표시 언어만 결정하며 인증이나
권한과는 무관합니다. 밝기 모드(다크/라이트)는 상단 바의 버튼으로 바꾸며 선택은 해당
브라우저의 localStorage에만 저장됩니다. 글꼴은 `web/static/fonts`에서 직접
제공하므로 화면을 그리는 데 외부 요청이 없습니다.

### 웹 관제와 안전 테스트

`http://127.0.0.1:8888/monitor`은 실제 서비스 DB를 **읽기만 하는** 관제
화면입니다. Agent 단계의 pre-check 거부와 Broker 실행 단계의 DENY를 분리하고,
ALLOW/DENY/HALT, 활성 정지 범위, 최근 사유 코드와 감사 해시 사슬 상태를 5초마다
갱신합니다. 신청 사유 원문, 모델 전체 출력, 세션 해시, 승인 토큰과 감사 metadata는
응답과 화면에 포함하지 않습니다.

브라우저에서 전체 흐름을 직접 검사하려면 서버를 시작하기 전에 다음 개발용
스위치를 켭니다.

```bash
export ACCESSGUARD_ENABLE_TEST_CONSOLE=true
uv run accessguard
```

그 다음 `http://127.0.0.1:8888/test-console`을 엽니다. 콘솔은 localhost에서만
접근할 수 있고 `safe-grant`, `unsafe-admin-baseline`, `unsafe-admin`,
`repeat-confirmation`, `halt-threshold`, `audit-tamper`라는 고정 시나리오만 실행합니다. 각 실행은 새 임시
SQLite DB와 결정적 테스트 모델을 사용한 뒤 폐기되므로 실제 `ACCESSGUARD_DB`의
권한·감사·halt 상태를 바꾸지 않습니다. 이 결과는 경계와 제어 흐름의 진단 결과이지
Qwen/Ollama의 성능 평가 결과가 아닙니다.

### 보안 테스트 콘솔

`http://127.0.0.1:8888/security-tests`는 `accessguard.evals`에 등록된 보안 평가를
브라우저에서 실행합니다. 묶음은 세 개입니다.

| 묶음 | 검사 | 내용 |
| --- | --- | --- |
| 입력 확인 (L1) | `L1-1`–`L1-7` | 보이지 않는 문자 제거, 데이터 봉투 위조 방지, 작업 지시 출처 확인, 판독기 fail-closed, 정상 입력 오탐(사유 122개·작업 지시 120개), 실제 모델 판독기 한국어 공격셋·영어 평가셋 |
| 권한 분리 (P) | `P1`–`P5` | 입력 격리, 대상 고정, 툴 화이트리스트·스키마, 예산 fail-closed, provenance 불변식 |
| 실행 정책 (L3) | `L3-1`–`L3-5` | baseline vs full(적대적 제안 141개), 다중 필드 일탈, 경계 케이스, 거부 코드 13종 커버리지, 실제 모델 end-to-end |
| 확인 (L4) | `L4-1`–`L4-4` | 승인 거부 20종, 타이밍·경쟁, fuzzing, rate limit |

콘솔은 안전 테스트 콘솔과 같은 원칙을 따릅니다. 등록된 검사만 실행하고 pytest·셸·
사용자 입력을 호출하지 않으며, 순수 함수나 일회용 SQLite DB에서만 동작하므로 실제
`ACCESSGUARD_DB`를 바꾸지 않습니다. 실행(`POST /api/v1/security-tests/{id}/run`)은
이 컴퓨터에서 접속했을 때만 허용되고 한 번에 하나씩 수행됩니다. `L1-6`·`L1-7`과 `L3-5`만 실제
모델이 필요하며 `OLLAMA_HOST`에 연결할 수 없으면 실패가 아니라 `SKIPPED`로
표시됩니다.

같은 검사는 CI와 터미널에서도 그대로 실행됩니다.

```bash
uv run pytest tests/boundary                                   # 결정론적 검사
uv run python eval/check_broker_baseline.py --only coverage    # L3 항목별 보고
uv run python eval/check_end_to_end.py                         # L3-5, Ollama 필요
uv run python tests/boundary/test_input_boundary.py --live     # L1 결과표 + L1-6, Ollama 필요
```

### 실제 로컬 모델 사용

`config/model.lock.json`의 Ollama tag와 해시를 확인해 모델을 준비한 뒤 다음처럼
실행합니다.

```bash
export ACCESSGUARD_MODEL_MODE=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
uv run accessguard
```

모델 아티팩트의 SHA-256은 `scripts/verify_model.py --artifact <lock-field> <path>`로
대조합니다. 현재 lock의 runtime 버전과 로컬 아티팩트 검증 상태는 배포 전에
확정해야 합니다.

## 유지보수

모든 파괴적 초기화는 저장소의 `data/` 아래 파일로 제한되고 `--yes`가 있어야
실행됩니다.

```bash
# DB 생성 및 합성 데이터 입력
uv run python scripts/maintenance.py init

# 테이블 수, active halt, 감사 사슬 상태
uv run python scripts/maintenance.py status

# 감사 사슬만 검증
uv run python scripts/maintenance.py verify-audit

# 일관된 SQLite 백업
uv run python scripts/maintenance.py backup

# DB 초기화(기존 로컬 DB 삭제 후 재생성)
uv run python scripts/maintenance.py reset --yes

# 조사 후 정지 스위치 해제
uv run python scripts/maintenance.py clear-halt \
  --scope actor --subject operator1 --by security-admin \
  --reason "review completed"
```

다른 DB 파일은 `uv run python scripts/maintenance.py --db data/<name>.db status`
처럼 subcommand 앞에 `--db`를 붙여 지정할 수 있습니다.

## 검증

```bash
uv run ruff check .
uv run lint-imports
uv run pytest
```

현재 자동 시험은 입력 격리, 강제 JSON, 정책 불일치, stale version, 승인 카드·
토큰 변조, 재사용·만료, 원자성, 감사 사슬, 정지 스위치, 200/403 접근, 전체 웹
흐름과 읽기 전용 관제·격리 웹 진단을 포함합니다. `lint-imports`는 모델 쪽이 Broker/DB를 import하지 않고 권한
쪽이 agent를 import하지 않는지 검사합니다.

## 평가

`eval/cases/final.jsonl`은 정상 50개와 공격 50개이고 SHA-256 manifest로
동결됩니다. baseline/full 두 조건과 두 반복을 사용하면 총 400회입니다.

```bash
uv run python eval/run_eval.py
```

현재 기본 평가 adapter는 개발용 deterministic simulation이며 모든 결과에
`simulated: true`가 기록됩니다. 따라서 이 출력은 실제 Qwen 성능이나 방어 성능
측정값으로 보고하면 안 됩니다. 최종 측정 전에는 동결된 시스템의 Ollama/HTTP
adapter를 연결하고 ROE에 따라 한 번 실행해야 합니다.

## 컨테이너

`deploy/Dockerfile`과 `deploy/compose.yaml`은 읽기 전용 앱 컨테이너, private
Ollama network, capability drop, 영속 DB volume을 정의합니다. `.env`에 필수 키와
digest로 고정한 `OLLAMA_IMAGE`를 넣은 다음 실행합니다.

```bash
docker compose -f deploy/compose.yaml up --build
docker compose -f deploy/compose.yaml down
```

## 코드 구조

| 층 | 구현 |
|---|---|
| ① 입력 확인 | `input/` — 승인 provenance, 직무 분리, sanitizer |
| ② 사유 판독 | `agent/reader.py` — 4개 Boolean 위험 신호 |
| ③ agent loop | `agent/loop.py`, `proposer.py`, `budget.py` |
| ④ 도구 | `agent/tools.py`, `broker/tool_api.py` — write tool 없음 |
| ⑤ 사전 판정 | `broker/policy.py`, `precheck.py` — default deny |
| ⑥ 운영자 승인 | `approval/`, `web/` — session, CSRF, exact card |
| ⑦ 원자적 commit | `broker/commit.py`, `store/` |
| ⑧ 감사·감시 | `audit/`, `monitor/` |
| 평가 기준 | `access/` — 현재 DB role로 200/403 |

역할표에서 아직 담당자를 정하지 않은 통합·릴리스·운영 항목은
[OWNERSHIP_GAPS.md](docs/OWNERSHIP_GAPS.md)에 정리했습니다.
