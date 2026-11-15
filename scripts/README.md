# scripts/ · 보조 스크립트

팀 PC가 Windows라서 bash 대신 Python으로 씁니다. 실행은 uv run python scripts/<파일>.py.
생성한 .env 값은 실행 전에 환경변수로 로드해야 앱과 초기화 스크립트가 같은
작업지시 서명 키를 사용합니다.

- DB 생성: maintenance.py init
- DB·감사 상태: maintenance.py status
- 감사 사슬만 검증: maintenance.py verify-audit
- 일관된 SQLite 백업: maintenance.py backup
- 검토 후 정지 해제: maintenance.py clear-halt --scope actor --subject NAME --by ADMIN --reason TEXT
- 로컬 합성 DB 재생성: maintenance.py reset --yes
- 비밀 생성: generate_secrets.py --output .env
- 평가 사례 재생성: generate_eval_cases.py --force
- 모델 artifact 해시 대조:
  verify_model.py --artifact weights_sha256 /path/to/ollama/blob

reset은 저장소의 data/ 아래 DB만 지울 수 있고, 명시적인 --yes가 필요합니다.
generate_eval_cases.py --force는 동결한 최종 사례를 바꾸므로 평가 시작 후에는
실행하지 않습니다.
