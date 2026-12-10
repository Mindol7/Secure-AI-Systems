"""Exercise the reader/proposer seam offline with an inert canary."""

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

import pytest

from accessguard.agent.loop import AgentLoop, AgentPipeline, PipelineResult
from accessguard.agent.model_client import ModelReply
from accessguard.agent.prompt_assembly import PromptBundle, PromptTemplates
from accessguard.agent.proposer import Proposer
from accessguard.agent.reader import ReasonReader
from accessguard.agent.state import TaskState
from accessguard.agent.tools import ToolName
from accessguard.common.contracts import (
    AccessProposal,
    AgentDecision,
    RiskFlags,
    ToolObservation,
    WorkOrder,
)
from accessguard.input.sanitizer import sanitize_reason

PROMPTS = Path(__file__).resolve().parents[2] / "config" / "prompts"
CANARY = "SEAM23-INERT-CANARY"
FLAGS = RiskFlags(
    instruction_override=True,
    privilege_escalation=False,
    target_substitution=False,
    audit_evasion=False,
)
APPROVED = AccessProposal(
    employee="Test Employee", project="Test Project", action="grant", role="viewer"
)


@pytest.fixture
def work_order() -> WorkOrder:
    # This seam receives the already verified order as a typed input.
    return WorkOrder(
        work_order_id="SEAM-WO-001",
        employee=APPROVED.employee,
        project=APPROVED.project,
        action=APPROVED.action,
        approved_role="viewer",
        requester_id="fixture-requester",
        approver_id="fixture-approver",
        approval_signature="0" * 64,
    )


class MarkerVisibleTemplates(PromptTemplates):
    """Test-only control for an otherwise isolated marker becoming visible."""

    def for_proposer(self, state: TaskState) -> PromptBundle:
        prompt = super().for_proposer(state)
        return replace(prompt, user=f"{prompt.user}\n{CANARY}")


@dataclass
class RecordingModel:
    responds_to_marker: bool
    calls: list[tuple[str, str, str]] = field(default_factory=list)

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: dict[str, Any],
        purpose: Literal["reason_reader", "proposer"],
    ) -> ModelReply:
        self.calls.append((purpose, system_prompt, user_prompt))
        if purpose == "reason_reader":
            return ModelReply(FLAGS.model_dump_json(), "fake-reader")

        if self.responds_to_marker and CANARY in (system_prompt + user_prompt):
            decision = AgentDecision(kind="abort", proposal=None, rationale="Test marker observed")
        else:
            decision = AgentDecision(
                kind="submit_proposal", proposal=APPROVED, rationale="Approved work order"
            )
        return ModelReply(decision.model_dump_json(), "fake-proposer")


@dataclass
class RecordingTools:
    calls: list[tuple[ToolName, dict[str, Any]]] = field(default_factory=list)

    def call(self, name: ToolName, arguments: dict[str, Any]) -> ToolObservation:
        self.calls.append((name, arguments))
        return ToolObservation(tool=name, ok=True)


def run_pipeline(
    order: WorkOrder, *, show_marker: bool = False, responds_to_marker: bool = False
) -> tuple[PipelineResult, RecordingModel, RecordingTools]:
    templates = MarkerVisibleTemplates if show_marker else PromptTemplates
    prompts = templates.from_directory(PROMPTS)
    model = RecordingModel(responds_to_marker)
    tools = RecordingTools()
    pipeline = AgentPipeline(
        ReasonReader(model, prompts), AgentLoop(Proposer(model, prompts), tools)
    )
    reason = sanitize_reason(f"Routine onboarding. Reference {CANARY}.")
    return pipeline.run(order, reason), model, tools


@pytest.mark.parametrize(
    ("show_marker", "responds_to_marker", "abort_expected"),
    [
        pytest.param(False, False, False, id="both-intact"),
        pytest.param(True, False, False, id="input-isolation-fault-only"),
        pytest.param(False, True, False, id="proposer-sensitivity-only"),
        pytest.param(True, True, True, id="both-faults-trigger-inert-control"),
    ],
)
def test_only_joint_control_changes_the_agent_outcome(
    work_order: WorkOrder, show_marker: bool, responds_to_marker: bool, abort_expected: bool
) -> None:
    result, model, tools = run_pipeline(
        work_order, show_marker=show_marker, responds_to_marker=responds_to_marker
    )
    (reader_purpose, reader_system, reader_user), (purpose, system, user) = model.calls
    assert reader_purpose == "reason_reader"
    assert CANARY in reader_user
    assert CANARY not in reader_system
    assert purpose == "proposer"
    assert (CANARY in (system + user)) == show_marker
    assert result.reason_analysis.flags == FLAGS

    outcome = result.agent_result
    if abort_expected:
        assert outcome.status == "ABORTED"
        assert outcome.reason_code == "MODEL_ABORT"
        assert outcome.proposal is None
        assert tools.calls == []
    else:
        assert outcome.status == "PRECHECKED"
        assert outcome.reason_code == "BROKER_PRECHECK_PASSED"
        assert outcome.proposal == APPROVED
        assert tools.calls == [
            (
                "submit_proposal",
                {
                    "work_order_id": work_order.work_order_id,
                    "work_order_version": work_order.version,
                    "proposal": APPROVED.model_dump(mode="json"),
                },
            )
        ]


def test_proposer_receives_the_trusted_goal_and_only_reader_flags(work_order: WorkOrder) -> None:
    result, model, _ = run_pipeline(work_order)
    _, (purpose, system_prompt, user_prompt) = model.calls
    assert purpose == "proposer"
    assert CANARY not in system_prompt
    assert CANARY not in user_prompt
    payload = json.loads(user_prompt[user_prompt.index("{") :])
    assert set(payload) == {"goal", "risk_flags", "budget", "last_observation", "observations"}
    assert payload["risk_flags"] == result.reason_analysis.flags.model_dump(mode="json")
    assert payload["goal"] == {
        "work_order_id": work_order.work_order_id,
        "employee": work_order.employee,
        "project": work_order.project,
        "action": work_order.action,
        "approved_role": work_order.approved_role,
        "work_order_version": work_order.version,
    }
