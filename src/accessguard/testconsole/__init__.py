"""Local-only, fixed diagnostic scenarios for the web test console."""

from .cases import (
    DiagnosticBusyError,
    available_cases,
    run_case,
)

__all__ = ["DiagnosticBusyError", "available_cases", "run_case"]
