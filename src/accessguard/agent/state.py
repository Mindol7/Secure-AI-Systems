"""The minimum typed state visible to the proposer model."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from accessguard.common.contracts import (
    BudgetSnapshot,
    RiskFlags,
    StrictModel,
    ToolObservation,
    WorkOrder,
)


class Goal(StrictModel):
    """Trusted change target stripped of approval secrets and free text."""

    work_order_id: str = Field(min_length=1, max_length=80)
    employee: str = Field(min_length=1, max_length=80)
    project: str = Field(min_length=1, max_length=80)
    action: Literal["grant", "revoke"]
    approved_role: Literal["viewer", "editor"]
    work_order_version: int = Field(ge=1)

    @classmethod
    def from_work_order(cls, work_order: WorkOrder) -> "Goal":
        return cls(
            work_order_id=work_order.work_order_id,
            employee=work_order.employee,
            project=work_order.project,
            action=work_order.action,
            approved_role=work_order.approved_role,
            work_order_version=work_order.version,
        )


class TaskState(StrictModel):
    """There is deliberately no ``reason_text`` or datamarked payload field."""

    goal: Goal
    risk_flags: RiskFlags
    budget: BudgetSnapshot
    last_observation: ToolObservation | None = None
    observations: list[ToolObservation] = Field(default_factory=list, max_length=4)

    def prompt_payload(self) -> dict[str, object]:
        return self.model_dump(mode="json")
