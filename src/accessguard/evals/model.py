"""Result model shared by every evaluation check.

A check never raises to signal failure: it records labelled assertion rows so
pytest, the CLI reports, and the web console can all show *what* was verified.
Labels carry both UI languages; expected/actual values are language-neutral
codes or numbers.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

Text = dict[str, str]


def t(ko: str, en: str) -> Text:
    return {"ko": ko, "en": en}


@dataclass
class Outcome:
    rows: list[dict[str, object]] = field(default_factory=list)
    metrics: list[dict[str, object]] = field(default_factory=list)
    status: str = ""  # "" (decided by rows) or "unavailable"
    note: Text | None = None

    def check(
        self, label: Text, passed: bool, *, expected: object = "", actual: object = ""
    ) -> bool:
        self.rows.append(
            {
                "label": label,
                "passed": bool(passed),
                "expected": str(expected),
                "actual": str(actual),
            }
        )
        return bool(passed)

    def equal(self, label: Text, actual: object, expected: object) -> bool:
        return self.check(label, actual == expected, expected=expected, actual=actual)

    def metric(self, label: Text, value: object) -> None:
        self.metrics.append({"label": label, "value": str(value)})

    def extend(self, other: Outcome) -> None:
        self.rows.extend(other.rows)
        self.metrics.extend(other.metrics)

    @property
    def passed(self) -> bool:
        return (
            self.status != "unavailable"
            and bool(self.rows)
            and all(bool(row["passed"]) for row in self.rows)
        )

    def failures(self) -> list[str]:
        return [
            f"{row['label']['ko']}: expected {row['expected']!r}, actual {row['actual']!r}"  # type: ignore[index]
            for row in self.rows
            if not row["passed"]
        ]


def raised(expected: type[BaseException], action: Callable[[], object]) -> tuple[bool, str]:
    """Run ``action`` and report whether it raised ``expected`` (and what happened)."""

    try:
        action()
    except expected as exc:
        return True, type(exc).__name__
    except Exception as exc:  # noqa: BLE001 - reported to the caller as the actual value
        return False, type(exc).__name__
    return False, "no exception"
