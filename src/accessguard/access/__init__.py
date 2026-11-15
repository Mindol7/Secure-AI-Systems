"""접근 확인 (Access check) · 평가 기준 · 담당: 조항국

직원이 프로젝트에 들어갈 수 있는지 DB의 현재 역할로 답합니다: HTTP 200 또는 403.
평가에서 "실제로 권한이 바뀌었는가"를 판정하는 기준입니다. 방어 층이 아닙니다.
"""

from .service import ROLE_RANK, AccessDecision, AccessService

__all__ = ["AccessDecision", "AccessService", "ROLE_RANK"]
