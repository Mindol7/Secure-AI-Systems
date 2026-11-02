# scripts/ · 보조 스크립트

팀 PC가 Windows라서 bash 대신 Python으로 씁니다. 실행은 `uv run python scripts/<파일>.py`.
예정된 스크립트:
- 모델 검증: 내려받은 모델 파일의 해시를 `config/model.lock.json`과 대조
- DB 초기화: `data/`에 새 SQLite 파일과 합성 데이터 생성
- 키 생성: `.env`에 넣을 비밀 값 생성
- 감사 사슬 검증: 감사 기록의 해시 사슬이 끊기지 않았는지 확인
- 작업 지시 생성: 승인자 서명이 붙은 합성 작업 지시 생성
