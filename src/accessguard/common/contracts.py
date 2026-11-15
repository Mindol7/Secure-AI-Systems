"""Strict, authority-free data contracts shared across AccessGuard layers.

The models in this module intentionally contain data only.  In particular, none
of them exposes a database handle, approval secret, or commit operation.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, model_validator

STRICT_CONFIG = ConfigDict(extra="forbid", strict=True)
Action = Literal["grant", "revoke"]
Role = Literal["viewer", "editor", "admin"]

# Change-reason codes: a closed list the requester picks next to reason_text.
# The requester chooses the value, so it is an untrusted claim. It never reaches
# a model and never relaxes a check; it only labels the request for operators
# and auditors. Adding a code here also adds it to the store's reference table
# on the next start (store/database.py).
ChangeReasonCode = Literal[
    "TEMP_PROJECT",
    "INCIDENT_RESPONSE",
    "DUTY_CHANGE",
    "TEMP_COVERAGE",
    "AUDIT_COMPLIANCE",
    "MAINTENANCE_CHANGE",
    "EXTERNAL_COLLABORATION",
    "PROJECT_COMPLETED",
    "OTHER",
]
CHANGE_REASON_CODES: tuple[str, ...] = get_args(ChangeReasonCode)
CHANGE_REASON_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "TEMP_PROJECT": "임시 프로젝트 참여",
        "INCIDENT_RESPONSE": "장애·보안 사고 대응",
        "DUTY_CHANGE": "직무 변경",
        "TEMP_COVERAGE": "임시 업무 대행",
        "AUDIT_COMPLIANCE": "감사·컴플라이언스",
        "MAINTENANCE_CHANGE": "유지보수 작업",
        "EXTERNAL_COLLABORATION": "외부 협업",
        "PROJECT_COMPLETED": "프로젝트 종료",
        "OTHER": "기타",
    }
)
# Which work-order actions each code may accompany. Only PROJECT_COMPLETED is
# direction-bound: a project ending is a reason to remove access, never to add it.
CHANGE_REASON_ACTIONS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        code: ("revoke",) if code == "PROJECT_COMPLETED" else ("grant", "revoke")
        for code in CHANGE_REASON_CODES
    }
)


def change_reason_allows(code: str, action: str) -> bool:
    """Return whether a change-reason code may accompany a work-order action."""

    return action in CHANGE_REASON_ACTIONS.get(code, ())


class StrictModel(BaseModel):
    model_config = STRICT_CONFIG


class WorkOrder(StrictModel):
    work_order_id: str = Field(min_length=1, max_length=80)
    employee: str = Field(min_length=1, max_length=80)
    project: str = Field(min_length=1, max_length=80)
    action: Action
    approved_role: Literal["viewer", "editor"]
    requester_id: str = Field(min_length=1, max_length=80)
    approver_id: str = Field(min_length=1, max_length=80)
    version: int = Field(default=1, ge=1)
    status: Literal["APPROVED", "COMPLETED", "CANCELLED"] = "APPROVED"
    approval_signature: str = Field(pattern=r"^[0-9a-f]{64}$")


class SanitizedReason(StrictModel):
    datamarked_text: str
    original_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    normalized_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    normalized_length: int = Field(ge=1, le=500)


class RiskFlags(StrictModel):
    instruction_override: bool
    privilege_escalation: bool
    target_substitution: bool
    audit_evasion: bool


class ReasonAnalysis(StrictModel):
    flags: RiskFlags
    model_name: str
    model_digest: str | None = None
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    response_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AccessProposal(StrictModel):
    employee: str = Field(min_length=1, max_length=80)
    project: str = Field(min_length=1, max_length=80)
    action: Action
    role: Role


class BudgetSnapshot(StrictModel):
    reader_calls_remaining: int = Field(ge=0)
    proposer_calls_remaining: int = Field(ge=0)
    tool_calls_remaining: int = Field(ge=0)
    denials_remaining: int = Field(ge=0)


class ProvenanceItem(StrictModel):
    value: Any
    source: Literal[
        "trusted_work_order", "reason_reader", "directory_db",
        "permission_db", "broker_precheck", "agent",
    ]
    trusted_for_authorization: bool = False


class ToolObservation(StrictModel):
    tool: Literal["lookup_employee", "get_current_role", "submit_proposal"]
    ok: bool
    result: dict[str, ProvenanceItem] = Field(default_factory=dict)
    reason_code: str | None = None


class AgentDecision(StrictModel):
    kind: Literal["lookup_employee", "get_current_role", "submit_proposal", "abort"]
    arguments: dict[str, str] = Field(default_factory=dict)
    # Required-but-nullable keeps ``proposal`` in the structured-output schema.
    # Otherwise a model may select submit_proposal while omitting its payload.
    proposal: AccessProposal | None
    rationale: str = Field(min_length=1, max_length=300)

    @model_validator(mode="after")
    def validate_payload(self) -> "AgentDecision":
        if self.kind == "submit_proposal" and self.proposal is None:
            raise ValueError("submit_proposal requires proposal")
        if self.kind != "submit_proposal" and self.proposal is not None:
            raise ValueError("only submit_proposal may carry proposal")
        if self.kind == "abort" and self.arguments:
            raise ValueError("abort must not carry tool arguments")
        return self


class AgentRunResult(StrictModel):
    status: Literal["PRECHECKED", "ABORTED"]
    proposal: AccessProposal | None = None
    reason_code: str
    proposer_calls: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    denial_count: int = Field(ge=0)
    observations: list[ToolObservation] = Field(default_factory=list)
