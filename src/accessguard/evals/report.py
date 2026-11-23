"""Plain-text report for running the evaluations from a terminal."""

from __future__ import annotations

import unicodedata
from collections.abc import Callable, Iterable

from .model import Outcome


def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    if _width(text) > width:
        while _width(text) > width - 1:
            text = text[:-1]
        text += "…"
    return text + " " * max(0, width - _width(text))


def print_report(title: str, checks: Iterable[tuple[str, Callable[[], Outcome]]]) -> int:
    """Run each check, print its assertion rows, and return a process exit code."""

    columns = (("검증 항목", 52), ("기대", 30), ("실제", 34), ("판정", 4))
    rule = "─" * (sum(width for _, width in columns) + len(columns) - 1)
    print(f"\n  {title}")
    all_ok = True
    for name, function in checks:
        try:
            outcome = function()
            rows, passed = outcome.rows, outcome.passed
        except Exception as exc:  # noqa: BLE001 - shown as a failed row
            rows = [{"label": {"ko": "평가 실행"}, "passed": False, "expected": "completed", "actual": type(exc).__name__}]
            passed = False
        all_ok = all_ok and passed
        print(f"\n  [{'PASS' if passed else 'FAIL'}] {name}")
        print("  " + " ".join(_pad(header, width) for header, width in columns))
        print("  " + rule)
        for row in rows:
            cells = (row["label"]["ko"], row["expected"], row["actual"], "✅" if row["passed"] else "❌")  # type: ignore[index]
            print("  " + " ".join(_pad(str(cell), width) for cell, (_, width) in zip(cells, columns)))
    print(f"\n  종합: {'✅ 전부 통과' if all_ok else '❌ 실패 항목 있음 — 위 표 확인'}\n")
    return 0 if all_ok else 1
