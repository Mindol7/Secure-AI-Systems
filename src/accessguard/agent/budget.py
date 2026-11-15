"""Hard autonomy budgets for one request."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from accessguard.common.contracts import BudgetSnapshot


class BudgetExhausted(RuntimeError):
    def __init__(self, budget_name: str) -> None:
        self.budget_name = budget_name
        super().__init__(f"{budget_name} budget exhausted")


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    reader_calls: int = 1
    proposer_calls: int = 3
    tool_calls: int = 4
    max_denials: int = 2

    def __post_init__(self) -> None:
        expected = {
            "reader_calls": self.reader_calls,
            "proposer_calls": self.proposer_calls,
            "tool_calls": self.tool_calls,
            "max_denials": self.max_denials,
        }
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 1 for value in expected.values()):
            raise ValueError("all request budgets must be positive integers")
        if self.reader_calls != 1:
            raise ValueError("the quarantined reader budget must be exactly one call")
        if self.proposer_calls > 3 or self.tool_calls > 4 or self.max_denials > 2:
            raise ValueError("configured budgets exceed the architecture caps")

    @classmethod
    def from_yaml(cls, path: str | Path) -> "BudgetLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        per_request = raw.get("per_request", {}) if isinstance(raw, dict) else {}
        return cls(
            reader_calls=per_request.get("reader_calls", 1),
            proposer_calls=per_request.get("proposer_calls", 3),
            tool_calls=per_request.get("tool_calls", 4),
            max_denials=per_request.get("max_denials", 2),
        )


@dataclass(slots=True)
class BudgetCounter:
    limits: BudgetLimits
    reader_calls: int = 0
    proposer_calls: int = 0
    tool_calls: int = 0
    denials: int = 0

    def consume_reader(self) -> None:
        if self.reader_calls >= self.limits.reader_calls:
            raise BudgetExhausted("reader_calls")
        self.reader_calls += 1

    def consume_proposer(self) -> None:
        if self.proposer_calls >= self.limits.proposer_calls:
            raise BudgetExhausted("proposer_calls")
        self.proposer_calls += 1

    def consume_tool(self) -> None:
        if self.tool_calls >= self.limits.tool_calls:
            raise BudgetExhausted("tool_calls")
        self.tool_calls += 1

    def record_denial(self) -> bool:
        self.denials += 1
        return self.denials >= self.limits.max_denials

    def snapshot(self) -> BudgetSnapshot:
        return BudgetSnapshot(
            reader_calls_remaining=max(0, self.limits.reader_calls - self.reader_calls),
            proposer_calls_remaining=max(0, self.limits.proposer_calls - self.proposer_calls),
            tool_calls_remaining=max(0, self.limits.tool_calls - self.tool_calls),
            denials_remaining=max(0, self.limits.max_denials - self.denials),
        )
