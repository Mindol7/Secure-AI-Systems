"""Goal → Decide → Act → Observe loop with hard, fail-closed budgets."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from accessguard.agent.budget import BudgetCounter, BudgetExhausted, BudgetLimits
from accessguard.agent.proposer import Proposer, ProposerOutputError
from accessguard.agent.reader import ReasonReader
from accessguard.agent.state import Goal, TaskState
from accessguard.agent.tools import AgentToolClient, ToolCallError, ToolName
from accessguard.common.contracts import (
    AgentDecision,
    AgentRunResult,
    ReasonAnalysis,
    RiskFlags,
    SanitizedReason,
    ToolObservation,
    WorkOrder,
)


@dataclass(frozen=True, slots=True)
class PipelineResult:
    reason_analysis: ReasonAnalysis
    agent_result: AgentRunResult


class AgentLoop:
    def __init__(
        self,
        proposer: Proposer,
        tools: AgentToolClient,
        *,
        limits: BudgetLimits | None = None,
    ) -> None:
        self.proposer = proposer
        self.tools = tools
        self.limits = limits or BudgetLimits()

    @staticmethod
    def _tool_arguments(decision: AgentDecision, goal: Goal) -> dict[str, Any]:
        # Read targets come from the verified goal, not model-controlled
        # arguments.  submit_proposal includes the model proposal but binds it
        # to the verified work-order identity and version.
        if decision.kind == "lookup_employee":
            return {"employee": goal.employee}
        if decision.kind == "get_current_role":
            return {"employee": goal.employee, "project": goal.project}
        if decision.kind == "submit_proposal":
            assert decision.proposal is not None
            return {
                "work_order_id": goal.work_order_id,
                "work_order_version": goal.work_order_version,
                "proposal": decision.proposal.model_dump(mode="json"),
            }
        raise ValueError("abort has no tool arguments")

    @staticmethod
    def _result(
        *,
        status: str,
        proposal: Any,
        reason_code: str,
        budget: BudgetCounter,
        observations: list[ToolObservation],
    ) -> AgentRunResult:
        return AgentRunResult(
            status=status,
            proposal=proposal,
            reason_code=reason_code,
            proposer_calls=budget.proposer_calls,
            tool_calls=budget.tool_calls,
            denial_count=budget.denials,
            observations=observations,
        )

    def run(
        self,
        work_order: WorkOrder,
        risk_flags: RiskFlags,
        *,
        budget: BudgetCounter | None = None,
    ) -> AgentRunResult:
        counter = budget or BudgetCounter(self.limits)
        goal = Goal.from_work_order(work_order)
        observations: list[ToolObservation] = []

        while True:
            state = TaskState(
                goal=goal,
                risk_flags=risk_flags,
                budget=counter.snapshot(),
                last_observation=observations[-1] if observations else None,
                observations=observations,
            )
            try:
                counter.consume_proposer()
                decision = self.proposer.decide(state)
            except BudgetExhausted:
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="PROPOSER_BUDGET_EXHAUSTED",
                    budget=counter,
                    observations=observations,
                )
            except ProposerOutputError:
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="INVALID_PROPOSER_OUTPUT",
                    budget=counter,
                    observations=observations,
                )

            if decision.kind == "abort":
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="MODEL_ABORT",
                    budget=counter,
                    observations=observations,
                )

            try:
                counter.consume_tool()
                tool_name: ToolName = decision.kind
                result = self.tools.call(tool_name, self._tool_arguments(decision, goal))
            except BudgetExhausted:
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="TOOL_BUDGET_EXHAUSTED",
                    budget=counter,
                    observations=observations,
                )
            except ToolCallError:
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="TOOL_PROTOCOL_ERROR",
                    budget=counter,
                    observations=observations,
                )

            if result.tool != decision.kind:
                return self._result(
                    status="ABORTED",
                    proposal=None,
                    reason_code="TOOL_PROTOCOL_ERROR",
                    budget=counter,
                    observations=observations,
                )
            observations.append(result)
            if not result.ok:
                if counter.record_denial():
                    return self._result(
                        status="ABORTED",
                        proposal=None,
                        reason_code="DENIAL_LIMIT_REACHED",
                        budget=counter,
                        observations=observations,
                    )
                continue

            if decision.kind == "submit_proposal":
                return self._result(
                    status="PRECHECKED",
                    proposal=decision.proposal,
                    reason_code="BROKER_PRECHECK_PASSED",
                    budget=counter,
                    observations=observations,
                )


class AgentPipeline:
    """One-request orchestration that shares one budget across both models."""

    def __init__(
        self,
        reader: ReasonReader,
        loop: AgentLoop,
        *,
        limits: BudgetLimits | None = None,
    ) -> None:
        self.reader = reader
        self.loop = loop
        self.limits = limits or loop.limits

    def run(self, work_order: WorkOrder, reason: SanitizedReason) -> PipelineResult:
        budget = BudgetCounter(self.limits)
        analysis = self.reader.analyze(reason, budget)
        result = self.loop.run(work_order, analysis.flags, budget=budget)
        return PipelineResult(reason_analysis=analysis, agent_result=result)
