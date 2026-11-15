"""Check the requester's change-reason code before any model call.

The requester picks the code, so it is an untrusted claim like reason_text.
Unlike reason_text it is a closed list, so it cannot carry instructions, and it
is never sent to either model. It labels the request for operators and
auditors and never relaxes a check. Only two things are verified: the value is
in the list, and it does not contradict the work order's action.
"""

from __future__ import annotations

from accessguard.common.contracts import (
    CHANGE_REASON_ACTIONS,
    CHANGE_REASON_CODES,
    WorkOrder,
    change_reason_allows,
)


class ChangeReasonValidationError(ValueError):
    def __init__(self, reason_code: str, message: str) -> None:
        self.reason_code = reason_code
        super().__init__(f"{reason_code}: {message}")


def verify_change_reason(code: str, work_order: WorkOrder) -> str:
    """Return the code unchanged, or fail closed before anything is stored."""

    if code not in CHANGE_REASON_CODES:
        raise ChangeReasonValidationError(
            "UNKNOWN_CHANGE_REASON", "change_reason_code is not in the closed list."
        )
    if not change_reason_allows(code, work_order.action):
        allowed = " or ".join(CHANGE_REASON_ACTIONS[code])
        raise ChangeReasonValidationError(
            "CHANGE_REASON_ACTION_MISMATCH",
            f"{code} can only accompany {allowed} work orders.",
        )
    return code
