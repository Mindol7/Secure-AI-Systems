"""Field-level provenance helpers for observations returned to the model."""

from __future__ import annotations

from typing import Any, Literal

from accessguard.common.contracts import ProvenanceItem, ToolObservation

Source = Literal[
    "trusted_work_order",
    "reason_reader",
    "directory_db",
    "permission_db",
    "broker_precheck",
    "agent",
]


def sourced(
    value: Any,
    source: Source,
    *,
    trusted_for_authorization: bool = False,
) -> ProvenanceItem:
    if trusted_for_authorization and source != "trusted_work_order":
        raise ValueError("only the verified work order can authorize a change")
    return ProvenanceItem(
        value=value,
        source=source,
        trusted_for_authorization=trusted_for_authorization,
    )


def observation(
    tool: str,
    *,
    ok: bool,
    values: dict[str, Any] | None = None,
    source: Source,
    reason_code: str | None = None,
) -> ToolObservation:
    return ToolObservation(
        tool=tool,
        ok=ok,
        result={key: sourced(value, source) for key, value in (values or {}).items()},
        reason_code=reason_code,
    )
