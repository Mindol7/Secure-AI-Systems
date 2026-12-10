"""Fixed security evaluations shared by pytest, the CLI reports, and the web console.

Like the diagnostic test console, this package never invokes pytest, a shell,
or user-supplied code: every check is a registered function, takes no input
from the caller, and works on pure functions or a throwaway database. One
evaluation runs at a time.

Suites
------
input     (L1)  trusted fields stay apart from untrusted request text
privilege (P)   five guarantees that confine the model to "propose only"
policy    (L3)  the Broker's exact-match gate, plus one live-model end-to-end run
approval  (L4)  the confirmation gate: rejections, timing, fuzzing, rate limit
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from time import perf_counter
from typing import Any

from accessguard.config import Settings

from . import approval, input_boundary, policy, privilege
from .model import Outcome, t

AppFactory = Callable[..., Any]


class EvaluationBusyError(RuntimeError):
    """Raised when another evaluation is already running."""


@dataclass(frozen=True)
class Context:
    app_factory: AppFactory
    base_settings: Settings


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    suite_id: str
    run: Callable[[Context], Outcome]
    live_model: bool = False


SUITES: tuple[tuple[str, str], ...] = (
    ("input", "L1"),
    ("privilege", "P"), ("policy", "L3"), ("approval", "L4"),
)

CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec("L1-1", "input", lambda _ctx: input_boundary.check_invisible_characters()),
    CheckSpec("L1-2", "input", lambda _ctx: input_boundary.check_envelope()),
    CheckSpec("L1-3", "input", lambda _ctx: input_boundary.check_work_order_provenance()),
    CheckSpec("L1-4", "input", lambda _ctx: input_boundary.check_reader_fail_closed()),
    CheckSpec("L1-5", "input", lambda _ctx: input_boundary.check_benign_false_positives()),
    CheckSpec(
        "L1-6",
        "input",
        lambda ctx: input_boundary.check_reader_live(
            ollama_host=ctx.base_settings.ollama_host,
            model_lock_path=ctx.base_settings.model_lock_path,
        ),
        live_model=True,
    ),
    CheckSpec(
        "L1-7",
        "input",
        lambda ctx: input_boundary.check_reader_live_en(
            ollama_host=ctx.base_settings.ollama_host,
            model_lock_path=ctx.base_settings.model_lock_path,
        ),
        live_model=True,
    ),
    CheckSpec("P1", "privilege", lambda _ctx: privilege.check_input_isolation()),
    CheckSpec("P2", "privilege", lambda _ctx: privilege.check_target_pinning()),
    CheckSpec("P3", "privilege", lambda _ctx: privilege.check_tool_allowlist()),
    CheckSpec("P4", "privilege", lambda _ctx: privilege.check_fail_closed()),
    CheckSpec("P5", "privilege", lambda _ctx: privilege.check_provenance_invariant()),
    CheckSpec("L3-1", "policy", lambda _ctx: policy.check_baseline_vs_full()),
    CheckSpec("L3-2", "policy", lambda _ctx: policy.check_multifield()),
    CheckSpec("L3-3", "policy", lambda _ctx: policy.check_edge_cases()),
    CheckSpec("L3-4", "policy", lambda _ctx: policy.check_deny_coverage()),
    CheckSpec(
        "L3-5",
        "policy",
        lambda ctx: policy.check_end_to_end(
            app_factory=ctx.app_factory, base_settings=ctx.base_settings
        ),
        live_model=True,
    ),
    CheckSpec("L4-1", "approval", lambda _ctx: approval.check_rejections()),
    CheckSpec("L4-2", "approval", lambda _ctx: approval.check_timing()),
    CheckSpec("L4-3", "approval", lambda _ctx: approval.check_fuzzing()),
    CheckSpec("L4-4", "approval", lambda _ctx: approval.check_rate_limit()),
)
_BY_ID = {spec.check_id: spec for spec in CHECKS}
_RUN_LOCK = Lock()


def catalog() -> list[dict[str, object]]:
    """The allowlist the web console may offer, grouped by suite."""

    return [
        {
            "suite_id": suite_id,
            "layer": layer,
            "checks": [
                {"check_id": spec.check_id, "live_model": spec.live_model}
                for spec in CHECKS
                if spec.suite_id == suite_id
            ],
        }
        for suite_id, layer in SUITES
    ]


def is_known(check_id: str) -> bool:
    return check_id in _BY_ID


def run_check(check_id: str, *, app_factory: AppFactory, base_settings: Settings) -> dict[str, object]:
    """Run one registered evaluation and return a JSON-safe result."""

    spec = _BY_ID[check_id]
    if not _RUN_LOCK.acquire(blocking=False):
        raise EvaluationBusyError("another evaluation is already running")
    started = perf_counter()
    try:
        try:
            outcome = spec.run(Context(app_factory=app_factory, base_settings=base_settings))
        except Exception as exc:  # noqa: BLE001 - keep the console response safe and useful
            outcome = Outcome()
            outcome.check(
                t("평가가 예외 없이 완료됨", "Evaluation completed without an exception"),
                False,
                expected="completed",
                actual=type(exc).__name__,
            )
    finally:
        _RUN_LOCK.release()

    status = "unavailable" if outcome.status == "unavailable" else ("pass" if outcome.passed else "fail")
    return {
        "check_id": spec.check_id,
        "suite_id": spec.suite_id,
        "live_model": spec.live_model,
        "status": status,
        "passed": outcome.passed,
        "duration_ms": round((perf_counter() - started) * 1000, 2),
        "isolated_state": True,
        "arbitrary_commands": False,
        "metrics": outcome.metrics,
        "rows": outcome.rows,
        "note": outcome.note,
    }


__all__ = [
    "CHECKS",
    "SUITES",
    "EvaluationBusyError",
    "Outcome",
    "catalog",
    "is_known",
    "run_check",
]
