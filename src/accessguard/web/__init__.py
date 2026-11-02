"""⑥ 담당자 화면 (web) · 담당: 조민혁

요청 입력, 승인 카드, 승인 버튼이 있는 화면과 그 API입니다.
- 세션, CSRF 토큰, Origin·Host 확인으로 승인 요청을 보호합니다.
- 승인되면 broker/commit.py를 부릅니다. agent/는 import하지 않습니다 (app.py가 연결).
- 화면 템플릿은 이 폴더 안 templates/에 둡니다.
"""
