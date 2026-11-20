"""Approved work-order provenance checks performed before any model call."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from accessguard.common.contracts import WorkOrder
from accessguard.common.hashing import verify_work_order_signature


@runtime_checkable
class ApprovalProvenanceVerifier(Protocol):
    """Boundary for a synthetic HMAC verifier or a future external PKI adapter."""

    def verify(self, work_order: WorkOrder) -> bool: ...


@dataclass(frozen=True, slots=True)
class HMACApprovalProvenanceVerifier:
    secret: str

    def verify(self, work_order: WorkOrder) -> bool:
        return verify_work_order_signature(self.secret, work_order)


class WorkOrderVerificationError(ValueError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def work_order_from_record(record: Mapping[str, object]) -> WorkOrder:
    """Project a database record onto the exact signed contract.

    Store-only columns such as ``created_at`` never enter either model state.
    Missing or mistyped signed fields still fail strict Pydantic validation.
    """

    signed_fields = (
        "work_order_id",
        "employee",
        "project",
        "action",
        "approved_role",
        "requester_id",
        "approver_id",
        "version",
        "status",
        "approval_signature",
    )
    return WorkOrder.model_validate({name: record[name] for name in signed_fields})

# The signature material joins these fields with "|" (common/hashing.py), so a
# field that contains "|" could shift the boundary and make two different work
# orders share one signature.  Control and format characters are rejected for
# the same reason: they make two values look alike to a person.
SIGNED_TEXT_FIELDS = (
    "work_order_id",
    "requester_id",
    "approver_id",
    "employee",
    "project",
)
SIGNATURE_SEPARATOR = "|"


def signed_fields_are_unambiguous(work_order: WorkOrder) -> bool:
    for name in SIGNED_TEXT_FIELDS:
        value = getattr(work_order, name)
        if SIGNATURE_SEPARATOR in value:
            return False
        if any(unicodedata.category(ch) in {"Cc", "Cf"} for ch in value):
            return False
    return True

def verify_approved_work_order(
    work_order: WorkOrder,
    verifier: ApprovalProvenanceVerifier,
) -> WorkOrder:
    """Fail closed unless approval state, separation of duty, and signature agree."""

    if work_order.status != "APPROVED":
        raise WorkOrderVerificationError("WORK_ORDER_NOT_APPROVED")
    if work_order.requester_id == work_order.approver_id:
        raise WorkOrderVerificationError("REQUESTER_IS_APPROVER")
    if not signed_fields_are_unambiguous(work_order):          
        raise WorkOrderVerificationError("INVALID_SIGNED_FIELD") 
    if not verifier.verify(work_order):
        raise WorkOrderVerificationError("INVALID_APPROVAL_SIGNATURE")
    return work_order
