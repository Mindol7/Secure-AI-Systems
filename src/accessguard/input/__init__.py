"""① 입력 확인 (Work-order check, Sanitizer) · 담당: 한주현

요청이 들어오면 가장 먼저 지나는 곳입니다.
- 작업 지시: 승인자 서명이 맞는지, 요청자와 승인자가 다른지 확인합니다.
- reason_text: NFKC 정규화, 500자 상한, datamarking으로 정제합니다.
- change_reason_code: 닫힌 목록의 값인지, 작업 지시의 동작과 모순되지 않는지 확인합니다.
정제된 사유는 판독기(agent/reader.py)에만 넘깁니다. 제안기로는 보내지 않습니다.
변경 사유 코드는 어느 모델에도 넘기지 않습니다. 저장과 감사 기록에만 씁니다.
"""

from accessguard.input.change_reason import (
    ChangeReasonValidationError,
    verify_change_reason,
)
from accessguard.input.sanitizer import (
    DATAMARK_END,
    DATAMARK_START,
    MAX_REASON_CHARACTERS,
    ReasonValidationError,
    normalize_reason,
    sanitize_reason,
)
from accessguard.input.work_order import (
    ApprovalProvenanceVerifier,
    HMACApprovalProvenanceVerifier,
    WorkOrderVerificationError,
    verify_approved_work_order,
    work_order_from_record,
)

__all__ = [
    "ApprovalProvenanceVerifier",
    "ChangeReasonValidationError",
    "DATAMARK_END",
    "DATAMARK_START",
    "HMACApprovalProvenanceVerifier",
    "MAX_REASON_CHARACTERS",
    "ReasonValidationError",
    "WorkOrderVerificationError",
    "normalize_reason",
    "sanitize_reason",
    "verify_approved_work_order",
    "verify_change_reason",
    "work_order_from_record",
]
