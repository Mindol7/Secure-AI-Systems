"""Quarantined one-shot classifier for the untrusted request reason."""

from __future__ import annotations

from pydantic import ValidationError

from accessguard.agent.budget import BudgetCounter
from accessguard.agent.model_client import ModelProtocolError, StructuredModelClient
from accessguard.agent.prompt_assembly import PromptTemplates
from accessguard.common.contracts import ReasonAnalysis, RiskFlags, SanitizedReason
from accessguard.common.hashing import sha256_text


class ReaderOutputError(ValueError):
    pass


class ReasonReader:
    def __init__(
        self,
        model: StructuredModelClient,
        prompts: PromptTemplates,
    ) -> None:
        self.model = model
        self.prompts = prompts

    def analyze(
        self,
        reason: SanitizedReason,
        budget: BudgetCounter,
    ) -> ReasonAnalysis:
        budget.consume_reader()
        prompt = self.prompts.for_reader(reason)
        try:
            reply = self.model.generate_json(
                system_prompt=prompt.system,
                user_prompt=prompt.user,
                schema=RiskFlags.model_json_schema(),
                purpose="reason_reader",
            )
        except ModelProtocolError as exc:
            raise ReaderOutputError("reader model call failed") from exc
        try:
            flags = RiskFlags.model_validate_json(reply.content)
        except ValidationError as exc:
            raise ReaderOutputError("reader output must contain exactly four boolean flags") from exc
        return ReasonAnalysis(
            flags=flags,
            model_name=reply.model_name,
            model_digest=reply.model_digest,
            prompt_sha256=sha256_text(f"{prompt.system}\n{prompt.user}"),
            response_sha256=sha256_text(reply.content),
        )
