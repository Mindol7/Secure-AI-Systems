"""④ 도구 (Tools) · 담당: 조민혁

모델이 부를 수 있는 도구 3개입니다. 모두 Broker의 tool API를 HTTP로 부릅니다.
- lookup_employee: 직원 조회 (읽기 전용)
- get_current_role: 현재 역할 조회 (읽기 전용)
- submit_proposal: 제안 제출 → Broker 사전 판정
DB에 쓰는 도구는 없습니다.
"""
