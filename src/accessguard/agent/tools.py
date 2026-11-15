"""Closed agent tool surface: two reads and one non-committing pre-check."""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

import httpx
from pydantic import ValidationError

from accessguard.common.contracts import ToolObservation

ToolName = Literal["lookup_employee", "get_current_role", "submit_proposal"]

TOOL_PATHS: dict[ToolName, str] = {
    "lookup_employee": "/api/agent-tools/lookup-employee",
    "get_current_role": "/api/agent-tools/get-current-role",
    "submit_proposal": "/api/agent-tools/submit-proposal",
}


class ToolCallError(RuntimeError):
    pass


@runtime_checkable
class AgentToolClient(Protocol):
    def call(self, name: ToolName, arguments: dict[str, Any]) -> ToolObservation: ...


def _validate_arguments(name: ToolName, arguments: dict[str, Any]) -> None:
    required: dict[ToolName, set[str]] = {
        "lookup_employee": {"employee"},
        "get_current_role": {"employee", "project"},
        "submit_proposal": {"work_order_id", "work_order_version", "proposal"},
    }
    if set(arguments) != required[name]:
        raise ToolCallError(f"invalid arguments for allowlisted tool {name}")


class HttpAgentToolClient:
    """HTTP adapter that cannot address arbitrary paths or a commit endpoint."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8888",
        agent_token: str | None = None,
        request_id: str | None = None,
        timeout_seconds: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout_seconds,
        )
        self._agent_token = agent_token
        self._request_id = request_id

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "HttpAgentToolClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def call(self, name: ToolName, arguments: dict[str, Any]) -> ToolObservation:
        if name not in TOOL_PATHS:
            raise ToolCallError("tool is not allowlisted")
        _validate_arguments(name, arguments)
        if name == "submit_proposal" and not self._request_id:
            raise ToolCallError("submit_proposal requires a server-issued request_id")
        headers = {}
        if self._agent_token:
            headers["X-AccessGuard-Agent-Token"] = self._agent_token
        if self._request_id:
            headers["X-AccessGuard-Request-ID"] = self._request_id
        try:
            response = self._client.post(TOOL_PATHS[name], json=arguments, headers=headers)
            response.raise_for_status()
            observation = ToolObservation.model_validate(response.json())
        except (httpx.HTTPError, ValueError, ValidationError) as exc:
            raise ToolCallError(f"tool call failed: {name}") from exc
        if observation.tool != name:
            raise ToolCallError("tool response name does not match request")
        return observation
