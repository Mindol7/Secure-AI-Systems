"""Runtime settings kept outside the model-facing packages.

The application is deliberately usable with synthetic data and an offline fake
model.  Production-like runs should provide all three secrets through the
environment and set ``ACCESSGUARD_MODEL_MODE=ollama``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPOSITORY_ROOT = PACKAGE_ROOT.parents[1]
SUPPORTED_UI_LANGUAGES = frozenset({"ko", "en"})


def _env_path(name: str, default: Path) -> Path:
    value = os.getenv(name)
    return Path(value).expanduser().resolve() if value else default.resolve()


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    if value.casefold() in {"1", "true", "yes", "on"}:
        return True
    if value.casefold() in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a Boolean value")


def _env_ui_language() -> str:
    return os.getenv("ACCESSGUARD_UI_LANGUAGE", "ko").strip().casefold()


@dataclass(frozen=True, slots=True)
class Settings:
    """Resolved application configuration.

    The development secrets are explicit and intentionally labelled.  They are
    sufficient only for the local synthetic demo; deployment scripts reject
    them before starting a non-development service.
    """

    host: str = os.getenv("ACCESSGUARD_HOST", "127.0.0.1")
    port: int = int(os.getenv("ACCESSGUARD_PORT", "8888"))
    database_path: Path = _env_path("ACCESSGUARD_DB", REPOSITORY_ROOT / "data" / "accessguard.db")
    policy_path: Path = _env_path("ACCESSGUARD_POLICY", REPOSITORY_ROOT / "config" / "policy.json")
    budget_path: Path = _env_path(
        "ACCESSGUARD_BUDGETS", REPOSITORY_ROOT / "config" / "budgets.yaml"
    )
    monitor_path: Path = _env_path(
        "ACCESSGUARD_MONITOR_RULES", REPOSITORY_ROOT / "config" / "monitor_rules.yaml"
    )
    model_lock_path: Path = _env_path(
        "ACCESSGUARD_MODEL_LOCK", REPOSITORY_ROOT / "config" / "model.lock.json"
    )
    ollama_host: str = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    model_mode: str = os.getenv("ACCESSGUARD_MODEL_MODE", "fake").lower()
    model_name: str = os.getenv("ACCESSGUARD_MODEL", "qwen3:4b-q4_K_M")
    ui_language: str = field(default_factory=_env_ui_language)
    operator_id: str = os.getenv("ACCESSGUARD_OPERATOR_ID", "operator1")
    operator_password: str = os.getenv("ACCESSGUARD_OPERATOR_PASSWORD", "accessguard")
    cookie_secure: bool = _env_bool("ACCESSGUARD_COOKIE_SECURE")
    enable_test_console: bool = _env_bool("ACCESSGUARD_ENABLE_TEST_CONSOLE")
    agent_api_token: str = os.getenv(
        "ACCESSGUARD_AGENT_API_TOKEN", "development-only-agent-api-token"
    )
    approval_hmac_key: str = os.getenv(
        "APPROVAL_HMAC_KEY", "development-only-approval-key-change-me"
    )
    approver_signing_key: str = os.getenv(
        "APPROVER_SIGNING_KEY", "development-only-approver-key-change-me"
    )

    def __post_init__(self) -> None:
        language = self.ui_language.strip().casefold()
        if language not in SUPPORTED_UI_LANGUAGES:
            allowed = ", ".join(sorted(SUPPORTED_UI_LANGUAGES))
            raise ValueError(f"ui_language must be one of: {allowed}")
        object.__setattr__(self, "ui_language", language)

    def ensure_runtime_dirs(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def development_secrets(self) -> bool:
        return any(
            value.startswith("development-only-")
            for value in (
                self.approval_hmac_key,
                self.approver_signing_key,
                self.agent_api_token,
            )
        )
