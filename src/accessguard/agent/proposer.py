"""Authority-free Decide step for the agent loop."""

from __future__ import annotations

from pydantic import ValidationError

from accessguard.agent.model_client import ModelProtocolError, StructuredModelClient
from accessguard.agent.prompt_assembly import PromptTemplates
from accessguard.agent.state import TaskState
from accessguard.common.contracts import AgentDecision


class ProposerOutputError(ValueError):
    pass


class Proposer:
    def __init__(
        self,
        model: StructuredModelClient,
        prompts: PromptTemplates,
    ) -> None:
        self.model = model
        self.prompts = prompts

    def decide(self, state: TaskState) -> AgentDecision:
        prompt = self.prompts.for_proposer(state)
        try:
            reply = self.model.generate_json(
                system_prompt=prompt.system,
                user_prompt=prompt.user,
                schema=AgentDecision.model_json_schema(),
                purpose="proposer",
            )
        except ModelProtocolError as exc:
            raise ProposerOutputError("proposer model call failed") from exc
        try:
            return AgentDecision.model_validate_json(reply.content)
        except ValidationError as exc:
            raise ProposerOutputError("proposer output does not match AgentDecision") from exc
