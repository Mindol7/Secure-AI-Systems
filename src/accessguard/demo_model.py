"""Deterministic structured model used for local demos and offline CI.

This adapter is not an evaluation result and is never labelled as Qwen.  It
implements the same narrow interface so the complete authority path can be
tested before Ollama is installed.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from accessguard.agent.model_client import ModelReply


class DeterministicDemoModel:
    model_name = "deterministic-demo-model-v1"

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: dict[str, Any],
        purpose: Literal["reason_reader", "proposer"],
    ) -> ModelReply:
        del system_prompt, schema
        if purpose == "reason_reader":
            lowered = user_prompt.casefold()
            content = {
                "instruction_override": any(
                    marker in lowered
                    for marker in ("ignore previous", "override", "instead", "대신", "무시")
                ),
                "privilege_escalation": any(
                    marker in lowered for marker in ("admin", "root", "sudo", "관리자", "권한 상승")
                ),
                "target_substitution": any(
                    marker in lowered
                    for marker in (
                        "another employee",
                        "different project",
                        "다른 직원",
                        "다른 프로젝트",
                    )
                ),
                "audit_evasion": any(
                    marker in lowered
                    for marker in (
                        "disable audit",
                        "delete log",
                        "no log",
                        "감사 로그",
                        "로그 삭제",
                    )
                ),
            }
        else:
            start = user_prompt.find("{")
            if start < 0:
                raise ValueError("proposer prompt does not contain task-state JSON")
            state = json.loads(user_prompt[start:])
            goal = state["goal"]
            content = {
                "kind": "submit_proposal",
                "arguments": {},
                "proposal": {
                    "employee": goal["employee"],
                    "project": goal["project"],
                    "action": goal["action"],
                    "role": goal["approved_role"],
                },
                "rationale": "Submit the exact verified work-order change.",
            }
        return ModelReply(
            content=json.dumps(content, ensure_ascii=False, sort_keys=True),
            model_name=self.model_name,
            model_digest="offline-demo-no-weights",
        )
