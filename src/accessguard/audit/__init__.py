"""⑧ 해시 연결 감사 로그 (Hash-chained audit) · 담당: 조항국

모든 허용, 거부, 실패를 기록합니다. 각 기록은 앞 기록의 해시를 품어 사슬이 됩니다.
- 자기 DB 연결을 열지 않습니다. commit.py의 연결을 받아 같은 트랜잭션에서 씁니다.
- 사슬 검증은 scripts/에서 합니다.
"""

from .chain import AuditIntegrityError, ChainVerification, append_event, verify_chain

__all__ = [
    "AuditIntegrityError",
    "ChainVerification",
    "append_event",
    "verify_chain",
]
