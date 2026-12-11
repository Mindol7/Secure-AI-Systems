"""Structured local-model client with a fake-friendly protocol."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import httpx


@dataclass(frozen=True, slots=True)
class ModelReply:
    content: str
    model_name: str
    model_digest: str | None = None
    # Token counts reported by the runtime (Ollama prompt_eval_count / eval_count).
    # None when the backend does not report them, e.g. the deterministic demo model.
    prompt_tokens: int | None = None
    output_tokens: int | None = None


@runtime_checkable
class StructuredModelClient(Protocol):
    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: dict[str, Any],
        purpose: Literal["reason_reader", "proposer"],
    ) -> ModelReply: ...


@dataclass(frozen=True, slots=True)
class OllamaSettings:
    model: str
    model_digest: str | None
    options: dict[str, Any]

    @classmethod
    def from_lock_file(cls, path: str | Path) -> "OllamaSettings":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        model = raw["model"]
        options = dict(raw.get("options", {}))
        # The lock records evaluation seeds as a list.  A caller chooses one
        # seed per run; Ollama accepts only a scalar seed.
        options.pop("seeds", None)
        options.pop("think", None)
        return cls(
            model=str(model["ollama_tag"]),
            model_digest=model.get("manifest_sha256"),
            options=options,
        )


class ModelProtocolError(RuntimeError):
    pass


class OllamaModelClient:
    """Call only Ollama chat generation; no tool schema is ever supplied."""

    def __init__(
        self,
        settings: OllamaSettings,
        *,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: float = 60.0,
        seed: int | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.settings = settings
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout_seconds,
        )
        self._options = dict(settings.options)
        if seed is not None:
            self._options["seed"] = seed

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "OllamaModelClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: dict[str, Any],
        purpose: Literal["reason_reader", "proposer"],
    ) -> ModelReply:
        try:
            response = self._client.post(
                "/api/chat",
                json={
                    "model": self.settings.model,
                    "stream": False,
                    "think": False,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "format": schema,
                    "options": self._options,
                },
                headers={"X-AccessGuard-Purpose": purpose},
            )
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ModelProtocolError("Ollama request or response failed") from exc
        content = body.get("message", {}).get("content")
        if not isinstance(content, str):
            raise ModelProtocolError("Ollama response does not contain message.content")
        return ModelReply(
            content=content,
            model_name=str(body.get("model", self.settings.model)),
            model_digest=self.settings.model_digest,
            prompt_tokens=_count(body.get("prompt_eval_count")),
            output_tokens=_count(body.get("eval_count")),
        )


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
