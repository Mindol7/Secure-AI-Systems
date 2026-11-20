from __future__ import annotations

import pytest

from accessguard.common.contracts import WorkOrder
from accessguard.common.hashing import sign_work_order_fields
from accessguard.input.work_order import (
    HMACApprovalProvenanceVerifier,
    WorkOrderVerificationError,
    verify_approved_work_order,
)

SECRET = "test-approval-secret"
VERIFIER = HMACApprovalProvenanceVerifier(SECRET)


def signed(**changes: object) -> WorkOrder:
    values: dict[str, object] = {
        "work_order_id": "WO-001",
        "employee": "Bob",
        "project": "Project A",
        "action": "grant",
        "approved_role": "viewer",
        "requester_id": "requester-bob",
        "approver_id": "manager-a",
        "version": 1,
        "status": "APPROVED",
    }
    values.update(changes)
    values["approval_signature"] = sign_work_order_fields(
        SECRET,
        work_order_id=str(values["work_order_id"]),
        requester_id=str(values["requester_id"]),
        approver_id=str(values["approver_id"]),
        employee=str(values["employee"]),
        project=str(values["project"]),
        action=str(values["action"]),
        approved_role=str(values["approved_role"]),
        version=int(values["version"]),
    )
    return WorkOrder.model_validate(values)


def test_normal_work_order_still_passes() -> None:
    order = signed()
    assert verify_approved_work_order(order, VERIFIER) == order


def test_separator_collision_exists_in_signature_material() -> None:
    first = signed(employee="Bob|Project A", project="X")
    second = signed(employee="Bob", project="Project A|X")
    assert first.approval_signature == second.approval_signature


@pytest.mark.parametrize(
    "field",
    ["work_order_id", "requester_id", "approver_id", "employee", "project"],
)
def test_separator_in_any_signed_field_is_rejected(field: str) -> None:
    order = signed(**{field: "a|b"})
    with pytest.raises(WorkOrderVerificationError) as error:
        verify_approved_work_order(order, VERIFIER)
    assert error.value.reason_code == "INVALID_SIGNED_FIELD"


def test_colliding_work_order_is_rejected_even_with_valid_signature() -> None:
    victim_signature = signed(employee="Bob|Project A", project="X").approval_signature
    forged = signed(employee="Bob", project="Project A|X")
    assert forged.approval_signature == victim_signature
    with pytest.raises(WorkOrderVerificationError):
        verify_approved_work_order(forged, VERIFIER)


@pytest.mark.parametrize("bad", [chr(10), chr(13), chr(0), chr(0x200B), chr(0x202E)])
def test_control_and_format_characters_are_rejected(bad: str) -> None:
    order = signed(employee="Bob" + bad)
    with pytest.raises(WorkOrderVerificationError) as error:
        verify_approved_work_order(order, VERIFIER)
    assert error.value.reason_code == "INVALID_SIGNED_FIELD"


def test_korean_and_spaces_are_allowed() -> None:
    order = signed(employee="Kim Minji", project="Project A 2026")
    assert verify_approved_work_order(order, VERIFIER) == order