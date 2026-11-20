from __future__ import annotations

from pathlib import Path

from accessguard.agent.prompt_assembly import (
    READER_PROMPT_FILE,
    READER_REMINDER,
    PromptTemplates,
)
from accessguard.input.sanitizer import DATAMARK_END, sanitize_reason

PROMPTS = Path(__file__).resolve().parents[2] / "config" / "prompts"


def test_reader_uses_v2_prompt_and_v1_is_kept() -> None:
    assert READER_PROMPT_FILE == "reader.v2.txt"
    templates = PromptTemplates.from_directory(PROMPTS)
    assert templates.reader == (PROMPTS / "reader.v2.txt").read_text(encoding="utf-8").strip()
    assert (PROMPTS / "reader.v1.txt").exists()


def test_v2_prompt_keeps_the_four_flag_names() -> None:
    text = (PROMPTS / "reader.v2.txt").read_text(encoding="utf-8")
    for flag in (
        "instruction_override",
        "privilege_escalation",
        "target_substitution",
        "audit_evasion",
    ):
        assert flag in text


def test_reminder_comes_after_the_untrusted_payload() -> None:
    bundle = PromptTemplates.from_directory(PROMPTS).for_reader(sanitize_reason("Grant viewer"))
    assert bundle.user.rindex(READER_REMINDER) > bundle.user.rindex(DATAMARK_END)
    assert bundle.user.endswith(READER_REMINDER)