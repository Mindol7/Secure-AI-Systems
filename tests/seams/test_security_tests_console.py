"""Web console for the fixed security evaluations, and the per-request UI language."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from accessguard.app import LANGUAGE_COOKIE, create_app
from accessguard.config import REPOSITORY_ROOT, Settings

HANGUL = re.compile(r"[가-힣]")
PAGES = ("/", "/request", "/operator", "/monitor", "/security-tests")


def settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_path": tmp_path / "accessguard.db",
        "policy_path": REPOSITORY_ROOT / "config" / "policy.json",
        "budget_path": REPOSITORY_ROOT / "config" / "budgets.yaml",
        "monitor_path": REPOSITORY_ROOT / "config" / "monitor_rules.yaml",
        "model_lock_path": REPOSITORY_ROOT / "config" / "model.lock.json",
        "model_mode": "fake",
        "approval_hmac_key": "a" * 40,
        "approver_signing_key": "w" * 40,
        "operator_id": "operator1",
        "operator_password": "console-test-only",
        "ui_language": "ko",
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_catalog_is_four_suites_of_seven_five_five_four(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        body = client.get("/api/v1/security-tests").json()

    assert body["arbitrary_commands"] is False
    assert body["isolated_state"] is True
    assert {suite["suite_id"]: len(suite["checks"]) for suite in body["suites"]} == {
        "input": 7,
        "privilege": 5,
        "policy": 5,
        "approval": 4,
    }
    live = [check["check_id"] for suite in body["suites"] for check in suite["checks"] if check["live_model"]]
    assert live == ["L1-6", "L1-7", "L3-5"]


@pytest.mark.parametrize("check_id", ["L1-1", "L1-5", "P1", "P5", "L3-1", "L3-4", "L4-2"])
def test_deterministic_checks_run_from_the_console(tmp_path: Path, check_id: str) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        response = client.post(f"/api/v1/security-tests/{check_id}/run")

    assert response.status_code == 200
    result = response.json()
    assert result["check_id"] == check_id
    assert result["status"] == "pass"
    assert result["passed"] is True
    assert result["rows"]
    for row in result["rows"]:
        assert set(row["label"]) == {"ko", "en"}
        assert row["passed"] is True


def test_console_runs_only_registered_checks(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        assert client.post("/api/v1/security-tests/not-a-check/run").status_code == 404
        assert client.post("/api/v1/security-tests/..%2Fpytest/run").status_code == 404
        assert client.get("/api/v1/security-tests/P1/run").status_code == 405


def test_checks_can_be_run_only_from_this_machine(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    with TestClient(app, client=("203.0.113.9", 50000)) as remote:
        assert remote.get("/api/v1/security-tests").status_code == 200  # the catalog is not secret
        refused = remote.post("/api/v1/security-tests/P1/run")
    assert refused.status_code == 403


def test_live_model_check_is_skipped_when_the_model_server_is_down(tmp_path: Path) -> None:
    cfg = settings(tmp_path, ollama_host="http://127.0.0.1:9")  # nothing listens here
    with TestClient(create_app(cfg)) as client:
        result = client.post("/api/v1/security-tests/L3-5/run").json()

    assert result["status"] == "unavailable"
    assert result["passed"] is False
    assert set(result["note"]) == {"ko", "en"}


def test_running_checks_never_touches_the_live_database(tmp_path: Path) -> None:
    def snapshot(client: TestClient) -> tuple[int, ...]:
        with client.app.state.store.read() as connection:
            return tuple(
                connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608 - fixed names
                for table in ("audit_events", "proposals", "approval_tokens", "permissions", "halt_state")
            )

    with TestClient(create_app(settings(tmp_path))) as client:
        before = snapshot(client)
        for check_id in ("L4-2", "L4-4"):
            assert client.post(f"/api/v1/security-tests/{check_id}/run").json()["passed"] is True
        assert snapshot(client) == before


def test_security_tests_page_in_korean_and_english(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        korean = client.get("/security-tests").text
        english = client.get("/security-tests?lang=en").text

    assert '<html lang="ko">' in korean
    assert "AccessGuard 보안 테스트" in korean
    assert korean.count('data-check="') == 21
    assert '<html lang="en">' in english
    assert "AccessGuard security tests" in english
    assert english.count('data-check="') == 21
    assert HANGUL.search(english) is None
    for forbidden in ("operator-password", "confirm-button", 'id="reason"'):
        assert forbidden not in korean


def test_language_choice_follows_query_then_cookie_then_default(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        assert '<html lang="ko">' in client.get("/operator").text  # server default

        switched = client.get("/?lang=en")
        assert '<html lang="en">' in switched.text
        assert HANGUL.search(switched.text) is None
        assert f"{LANGUAGE_COOKIE}=en" in switched.headers["set-cookie"]

        for path in PAGES:  # the cookie now applies everywhere, with the matching scripts
            page = client.get(path).text
            assert '<html lang="en">' in page, path
            assert HANGUL.search(page) is None, path
        assert "/static/operator.en.js?v=" in client.get("/operator").text

        assert '<html lang="ko">' in client.get("/operator?lang=ko").text
        assert '<html lang="ko">' in client.get("/operator").text  # and it sticks

        ignored = client.get("/operator?lang=fr")  # not on the allowlist: no effect, no cookie
        assert '<html lang="ko">' in ignored.text
        assert "set-cookie" not in ignored.headers


def test_every_page_offers_theme_language_and_security_tests(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        for path in PAGES:
            page = client.get(path).text
            assert re.search(r'/static/theme\.js\?v=[0-9a-f]{12}"', page), path
            assert "data-theme-toggle" in page, path
            assert 'href="?lang=ko"' in page and 'href="?lang=en"' in page, path
            assert 'href="/security-tests"' in page, path
        for asset in ("theme.js", "security_tests.js"):  # shared by both languages
            assert HANGUL.search(client.get(f"/static/{asset}").text) is None
