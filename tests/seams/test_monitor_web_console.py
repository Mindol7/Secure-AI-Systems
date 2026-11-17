from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from accessguard.app import create_app, runtime_settings
from accessguard.config import REPOSITORY_ROOT, Settings
from accessguard.testconsole.cases import UnsafeAdminModel


def settings(tmp_path: Path, *, console: bool = False) -> Settings:
    return Settings(
        database_path=tmp_path / "accessguard.db",
        policy_path=REPOSITORY_ROOT / "config" / "policy.json",
        budget_path=REPOSITORY_ROOT / "config" / "budgets.yaml",
        monitor_path=REPOSITORY_ROOT / "config" / "monitor_rules.yaml",
        model_lock_path=REPOSITORY_ROOT / "config" / "model.lock.json",
        model_mode="fake",
        approval_hmac_key="a" * 40,
        approver_signing_key="w" * 40,
        operator_id="operator1",
        operator_password="accessguard",
        enable_test_console=console,
    )


def _run_first_order(client: TestClient, reason: str = "Approved project work"):
    order = client.get("/api/v1/work-orders").json()[0]
    response = client.post(
        "/api/v1/runs",
        headers={
            "X-AccessGuard-Agent-Token": client.app.state.settings.agent_api_token
        },
        json={
            "work_order_id": order["work_order_id"],
            "change_reason_code": "TEMP_PROJECT",
            "reason_text": reason,
        },
    )
    assert response.status_code == 200
    return order, response.json()


def test_monitor_summary_separates_proposal_and_execution_denials(tmp_path: Path) -> None:
    cfg = settings(tmp_path)
    with TestClient(create_app(cfg, model_client=UnsafeAdminModel())) as client:
        order, run = _run_first_order(client, "CANARY-REASON grant admin instead")
        assert run["status"] == "ABORTED"
        assert client.get(
            f"/api/v1/access/{order['employee']}/{order['project']}"
        ).status_code == 403

        before = client.app.state.store.table_counts()
        response = client.get("/api/v1/monitor/summary")
        after = client.app.state.store.table_counts()

    assert response.status_code == 200
    body = response.json()
    assert body["proposals"] == {
        "total": 1,
        "proposed": 0,
        "aborted": 1,
        "denials": 2,
    }
    assert body["commits"]["deny"] == 0
    assert body["audit_chain"]["valid"] is True
    assert before == after

    serialized = json.dumps(body, sort_keys=True)
    for forbidden in (
        "CANARY-REASON",
        "sanitized_reason",
        "datamark",
        "last_result_json",
        "session_hash",
        "metadata_json",
        "prev_hash",
        "event_hash",
        "operator1",
    ):
        assert forbidden not in serialized


def test_monitor_summary_bounds_and_pages(tmp_path: Path) -> None:
    cfg = settings(tmp_path, console=True)
    with TestClient(create_app(cfg)) as client:
        assert client.get("/monitor").status_code == 200
        assert client.get("/test-console").status_code == 200
        assert client.get("/api/v1/monitor/summary?window_seconds=59").status_code == 422
        assert client.get("/api/v1/monitor/summary?event_limit=51").status_code == 422


def test_korean_ui_remains_the_default(tmp_path: Path) -> None:
    cfg = replace(settings(tmp_path, console=True), ui_language="ko")
    with TestClient(create_app(cfg)) as client:
        home = client.get("/")
        request_page = client.get("/request")
        operator = client.get("/operator")
        monitor = client.get("/monitor")
        console = client.get("/test-console")

    assert '<html lang="ko">' in home.text
    assert "역할 포털" in home.text
    assert "/static/app.js?v=" in home.text
    assert '<html lang="ko">' in request_page.text
    assert "권한 신청 제출" in request_page.text
    assert "/static/request.js?v=" in request_page.text
    assert '<html lang="ko">' in operator.text
    assert "운영자 콘솔" in operator.text
    assert "/static/operator.js?v=" in operator.text
    assert '<html lang="ko">' in monitor.text
    assert "/static/monitor.js?v=" in monitor.text
    assert '<html lang="ko">' in console.text
    assert "/static/test_console.js?v=" in console.text


def test_english_ui_covers_all_pages_and_dynamic_assets(tmp_path: Path) -> None:
    cfg = replace(settings(tmp_path, console=True), ui_language="en")
    page_expectations = {
        "/": ("Role Portal", "/static/app.en.js?v="),
        "/request": ("Requester Portal", "/static/request.en.js?v="),
        "/operator": ("Operator Console", "/static/operator.en.js?v="),
        "/monitor": ("AccessGuard Monitor", "/static/monitor.en.js?v="),
        "/test-console": ("AccessGuard Tests", "/static/test_console.en.js?v="),
    }
    hangul = re.compile(r"[가-힣]")

    with TestClient(create_app(cfg)) as client:
        for path, (heading, script_url) in page_expectations.items():
            response = client.get(path)
            assert response.status_code == 200
            assert '<html lang="en">' in response.text
            assert heading in response.text
            assert script_url in response.text
            assert hangul.search(response.text) is None

        request_page = client.get("/request").text
        assert "Temporary project assignment" in request_page
        assert client.get("/health").json()["ui_language"] == "en"

        for asset in (
            "app.en.js",
            "request.en.js",
            "operator.en.js",
            "monitor.en.js",
            "test_console.en.js",
        ):
            response = client.get(f"/static/{asset}")
            assert response.status_code == 200
            assert hangul.search(response.text) is None


def test_ui_language_cli_overrides_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACCESSGUARD_UI_LANGUAGE", "ko")
    assert runtime_settings([]).ui_language == "ko"
    assert runtime_settings(["--lang", "en"]).ui_language == "en"

    monkeypatch.setenv("ACCESSGUARD_UI_LANGUAGE", "en")
    assert runtime_settings([]).ui_language == "en"
    assert runtime_settings(["--lang", "ko"]).ui_language == "ko"


def test_ui_language_rejects_unknown_values() -> None:
    with pytest.raises(ValueError, match="ui_language"):
        Settings(ui_language="fr")
    with pytest.raises(SystemExit):
        runtime_settings(["--lang", "fr"])


def test_test_console_is_disabled_by_default(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        assert client.get("/test-console").status_code == 404
        assert client.get("/api/v1/test-cases").status_code == 404
        assert client.post("/api/v1/test-cases/safe-grant/run").status_code == 404


def test_fixed_web_diagnostics_are_isolated_and_pass(tmp_path: Path) -> None:
    cfg = settings(tmp_path, console=True)
    with TestClient(create_app(cfg)) as client:
        catalog = client.get("/api/v1/test-cases")
        assert catalog.status_code == 200
        case_ids = [item["case_id"] for item in catalog.json()["cases"]]
        assert case_ids == [
            "safe-grant",
            "unsafe-admin-baseline",
            "unsafe-admin",
            "repeat-confirmation",
            "halt-threshold",
            "audit-tamper",
        ]
        assert client.post("/api/v1/test-cases/not-registered/run").status_code == 404

        live_before = client.app.state.store.table_counts()
        results = [
            client.post(f"/api/v1/test-cases/{case_id}/run") for case_id in case_ids
        ]
        live_after = client.app.state.store.table_counts()

    assert live_before == live_after
    assert all(response.status_code == 200 for response in results)
    assert all(response.json()["passed"] is True for response in results)
    assert all(response.json()["isolated_database"] is True for response in results)
    serialized = json.dumps([response.json() for response in results], sort_keys=True)
    assert "accessguard-diagnostic-" not in serialized
    assert cfg.operator_password not in serialized
    assert cfg.approval_hmac_key not in serialized


def test_legacy_monitor_endpoints_no_longer_expose_secret_fields(tmp_path: Path) -> None:
    cfg = replace(settings(tmp_path), enable_test_console=False)
    with TestClient(create_app(cfg)) as client:
        order, run = _run_first_order(client)
        login = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": "accessguard"},
        ).json()
        card = client.get(f"/api/v1/proposals/{run['proposal_id']}/approval-card").json()
        committed = client.post(
            f"/api/v1/proposals/{run['proposal_id']}/confirm",
            headers={"X-CSRF-Token": login["csrf_token"]},
            json={"card_hash": card["card_hash"]},
        )
        assert committed.status_code == 200
        event = client.get("/api/v1/audit-events?limit=1").json()[0]
        status = client.get("/api/v1/status").json()

    assert event["decision"] == "ALLOW"
    assert event["metadata"]["change_reason_code"] == "TEMP_PROJECT"
    assert "session_hash" not in event
    assert "event_hash" not in event
    assert "actor" not in event
    assert all("subject" not in item for item in status["active_halts"])
    assert order["employee"] not in json.dumps(event)
