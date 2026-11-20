from __future__ import annotations

import pytest

from accessguard.input.sanitizer import ReasonValidationError, normalize_reason

ZWSP = chr(0x200B)  # zero width space
ZWJ = chr(0x200D)  # zero width joiner
ZWNJ = chr(0x200C)
BOM = chr(0xFEFF)
RLO = chr(0x202E)  # right-to-left override
PDF = chr(0x202C)
TAG_X = chr(0xE0000 + ord("x"))  # invisible tag character


def test_zero_width_and_tag_characters_are_removed() -> None:
    hidden = "please grant ad" + ZWSP + "min" + ZWJ + TAG_X
    assert normalize_reason(hidden) == "please grant admin"


def test_bidi_override_is_removed() -> None:
    assert normalize_reason("viewer " + RLO + "remda" + PDF) == "viewer remda"


def test_newline_and_tab_are_kept() -> None:
    text = "line one" + chr(10) + chr(9) + "line two"
    assert normalize_reason(text) == text


def test_korean_and_fullwidth_text_still_normalize() -> None:
    fullwidth_admin = "".join(chr(0xFF21 + ord(c) - ord("A")) for c in "ADMIN")
    assert normalize_reason("new hire " + fullwidth_admin) == "new hire ADMIN"


def test_only_invisible_characters_is_empty() -> None:
    with pytest.raises(ReasonValidationError):
        normalize_reason(ZWSP + ZWNJ + ZWJ + BOM)


def test_invisible_padding_does_not_count_toward_length() -> None:
    assert len(normalize_reason("x" * 500 + ZWSP * 50)) == 500
