# tests/architecture/ · 구조 규칙 시험

설계 원칙을 코드로 확인합니다.
- import 금지 규칙: 모델 쪽과 권한 쪽이 서로 import하지 않음 (`lint-imports`)
- 사유 canary: reason_text에 넣은 표식이 제안기 프롬프트에 절대 나타나지 않음
- 격리: Lab 5에서 agent 쪽 컨테이너가 DB를 열거나 커밋 경로에 닿지 못함
