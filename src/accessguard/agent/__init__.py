"""②③④ 모델 영역 (Agent loop) · 담당: 한주현(②), 조민혁(③④)

모델이 쓰는 코드가 모두 여기에 있습니다. 여기서 나온 것은 제안일 뿐 권한이 없습니다.
- broker/, store/, audit/, approval/, web/을 import할 수 없습니다 (CI가 검사).
- 도구는 Broker의 tool API를 HTTP로만 부릅니다. DB에 쓰는 도구는 없습니다.
"""

from accessguard.agent.budget import BudgetCounter, BudgetExhausted, BudgetLimits
from accessguard.agent.loop import AgentLoop, AgentPipeline, PipelineResult
from accessguard.agent.model_client import (
    ModelProtocolError,
    ModelReply,
    OllamaModelClient,
    OllamaSettings,
    StructuredModelClient,
)
from accessguard.agent.prompt_assembly import PromptBundle, PromptTemplates
from accessguard.agent.proposer import Proposer, ProposerOutputError
from accessguard.agent.reader import ReaderOutputError, ReasonReader
from accessguard.agent.state import Goal, TaskState
from accessguard.agent.tools import AgentToolClient, HttpAgentToolClient, ToolCallError

__all__ = [
    "AgentLoop",
    "AgentPipeline",
    "AgentToolClient",
    "BudgetCounter",
    "BudgetExhausted",
    "BudgetLimits",
    "Goal",
    "HttpAgentToolClient",
    "ModelProtocolError",
    "ModelReply",
    "OllamaModelClient",
    "OllamaSettings",
    "PipelineResult",
    "PromptBundle",
    "PromptTemplates",
    "Proposer",
    "ProposerOutputError",
    "ReaderOutputError",
    "ReasonReader",
    "StructuredModelClient",
    "TaskState",
    "ToolCallError",
]
