"""Frozen prompts: the active prompt files match their locked hashes and hold no secrets.

The model reads these files verbatim, so a silent edit changes system behaviour.
Changing a prompt therefore means a new versioned file and a new hash in
config/prompts/prompts.lock.json, reviewed in the same change.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from accessguard.agent.prompt_assembly import PROPOSER_PROMPT_FILE, READER_PROMPT_FILE
from accessguard.config import Settings

PROMPTS = Path(__file__).resolve().parents[2] / "config" / "prompts"
LOCK = json.loads((PROMPTS / "prompts.lock.json").read_text(encoding="utf-8"))
ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
SECRET_KEY_WORDS = ("PASSWORD", "KEY", "TOKEN", "SECRET")
MIN_SECRET_LENGTH = 8  # shorter values are too common to be treated as a secret
LONG_RANDOM = re.compile(r"[A-Za-z0-9+/_=-]{32,}")  # key/token-like runs, not prose


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _secret_values() -> list[str]:
    settings = Settings()
    values = [
        settings.operator_password,
        settings.agent_api_token,
        settings.approval_hmac_key,
        settings.approver_signing_key,
    ]
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and any(word in key.upper() for word in SECRET_KEY_WORDS):
                values.append(value.strip().strip("'\""))
    return [value for value in values if len(value) >= MIN_SECRET_LENGTH]


def test_lock_covers_exactly_the_active_prompts() -> None:
    assert {entry["file"] for entry in LOCK.values()} == {READER_PROMPT_FILE, PROPOSER_PROMPT_FILE}
    assert LOCK["reader"]["file"] == READER_PROMPT_FILE
    assert LOCK["proposer"]["file"] == PROPOSER_PROMPT_FILE


def test_active_prompt_files_match_the_locked_hashes() -> None:
    for role, entry in LOCK.items():
        actual = _sha256(PROMPTS / entry["file"])
        assert actual == entry["sha256"], (
            f"{role} prompt {entry['file']} changed (sha256 {actual}). "
            "Add a new versioned prompt file and update prompts.lock.json in the same change."
        )


def test_prompt_files_contain_no_secret_values() -> None:
    secrets = _secret_values()
    assert secrets, "expected at least the development secrets to be checked"
    for path in sorted(PROMPTS.glob("*.txt")):
        text = path.read_text(encoding="utf-8")
        leaked = sum(1 for value in secrets if value in text)
        # Never print the secret itself; the count and file name are enough to act on.
        assert leaked == 0, f"{path.name} contains {leaked} configured secret value(s)"


def test_prompt_files_contain_no_key_like_strings() -> None:
    for path in sorted(PROMPTS.glob("*.txt")):
        match = LONG_RANDOM.search(path.read_text(encoding="utf-8"))
        assert match is None, f"{path.name} contains a key-like string at offset {match.start()}"
