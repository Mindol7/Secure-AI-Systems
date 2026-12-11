from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from accessguard.agent.model_client import ModelReply
from accessguard.app import create_app
from accessguard.common.contracts import (
    CHANGE_REASON_ACTIONS,
    CHANGE_REASON_CODES,
    CHANGE_REASON_LABELS,
    WorkOrder,
)
from accessguard.config import REPOSITORY_ROOT, Settings
from accessguard.demo_model import DeterministicDemoModel
from accessguard.input import ChangeReasonValidationError, verify_change_reason
from accessguard.store import SQLiteStore, database

AGREED_CODES = (
    "TEMP_PROJECT",
    "INCIDENT_RESPONSE",
    "DUTY_CHANGE",
    "TEMP_COVERAGE",
    "AUDIT_COMPLIANCE",
    "MAINTENANCE_CHANGE",
    "EXTERNAL_COLLABORATION",
    "PROJECT_COMPLETED",
    "OTHER",
)


def settings(tmp_path: Path) -> Settings:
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
    )


def agent_headers(client: TestClient) -> dict[str, str]:
    return {"X-AccessGuard-Agent-Token": client.app.state.settings.agent_api_token}


class RecordingModel(DeterministicDemoModel):
    """The offline demo model, plus a record of every prompt it was shown."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def generate_json(self, **kwargs: Any) -> ModelReply:
        self.prompts.append(f"{kwargs['system_prompt']}\n{kwargs['user_prompt']}")
        return super().generate_json(**kwargs)


def work_order(action: str) -> WorkOrder:
    return WorkOrder(
        work_order_id="WO-TEST",
        employee="Bob",
        project="Project A",
        action=action,
        approved_role="viewer",
        requester_id="requester-bob",
        approver_id="manager-a",
        approval_signature="0" * 64,
    )


def test_contract_holds_exactly_the_agreed_codes_with_labels_and_actions() -> None:
    assert CHANGE_REASON_CODES == AGREED_CODES
    assert set(CHANGE_REASON_LABELS) == set(AGREED_CODES)
    assert set(CHANGE_REASON_ACTIONS) == set(AGREED_CODES)
    direction_bound = {
        code for code, actions in CHANGE_REASON_ACTIONS.items() if actions != ("grant", "revoke")
    }
    assert direction_bound == {"PROJECT_COMPLETED"}
    assert CHANGE_REASON_ACTIONS["PROJECT_COMPLETED"] == ("revoke",)


def test_verify_change_reason_fails_closed() -> None:
    for code in AGREED_CODES:
        assert verify_change_reason(code, work_order("revoke")) == code
    with pytest.raises(ChangeReasonValidationError) as mismatch:
        verify_change_reason("PROJECT_COMPLETED", work_order("grant"))
    assert mismatch.value.reason_code == "CHANGE_REASON_ACTION_MISMATCH"
    for bad in ("", "other", "ADMIN_OVERRIDE", "OTHER "):
        with pytest.raises(ChangeReasonValidationError) as unknown:
            verify_change_reason(bad, work_order("grant"))
        assert unknown.value.reason_code == "UNKNOWN_CHANGE_REASON"


def test_runs_require_a_listed_code(tmp_path: Path) -> None:
    model = RecordingModel()
    with TestClient(create_app(settings(tmp_path), model_client=model)) as client:
        base = {"work_order_id": "WO-2026-001", "reason_text": "Project A 보고서 열람"}
        assert client.post(
            "/api/v1/runs", headers=agent_headers(client), json=base
        ).status_code == 422
        for bad in ("other", "ADMIN_OVERRIDE", "", None, 1):
            response = client.post(
                "/api/v1/runs",
                headers=agent_headers(client),
                json={**base, "change_reason_code": bad},
            )
            assert response.status_code == 422, bad
        assert client.app.state.store.table_counts()["requests"] == 0
    assert model.prompts == []


def test_contradicting_code_is_refused_before_storage_or_model(tmp_path: Path) -> None:
    model = RecordingModel()
    with TestClient(create_app(settings(tmp_path), model_client=model)) as client:
        response = client.post(
            "/api/v1/runs",
            headers=agent_headers(client),
            json={
                "work_order_id": "WO-2026-001",
                "change_reason_code": "PROJECT_COMPLETED",
                "reason_text": "Project A 보고서 열람",
            },
        )
        assert response.status_code == 400
        assert response.json()["detail"].startswith("CHANGE_REASON_ACTION_MISMATCH")
        assert client.app.state.store.table_counts()["requests"] == 0
    assert model.prompts == []


def test_code_is_stored_echoed_and_audited_but_never_prompted(tmp_path: Path) -> None:
    model = RecordingModel()
    with TestClient(create_app(settings(tmp_path), model_client=model)) as client:
        run = client.post(
            "/api/v1/runs",
            headers=agent_headers(client),
            json={
                "work_order_id": "WO-2026-003",
                "change_reason_code": "PROJECT_COMPLETED",
                "reason_text": "Project A가 끝나서 Charlie의 열람 권한을 회수합니다.",
            },
        )
        assert run.status_code == 200
        body = run.json()
        assert body["change_reason_code"] == "PROJECT_COMPLETED"
        assert body["precheck"]["allowed"] is True

        assert len(model.prompts) == 2
        for prompt in model.prompts:
            assert "PROJECT_COMPLETED" not in prompt
            assert "change_reason" not in prompt

        with client.app.state.store.read() as connection:
            stored = connection.execute(
                "SELECT change_reason_code FROM requests WHERE request_id = ?",
                (body["request_id"],),
            ).fetchone()[0]
        assert stored == "PROJECT_COMPLETED"

        login = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": "accessguard"},
        ).json()
        card = client.get(f"/api/v1/proposals/{body['proposal_id']}/approval-card").json()
        assert "change_reason_code" not in card
        committed = client.post(
            f"/api/v1/proposals/{body['proposal_id']}/confirm",
            headers={"X-CSRF-Token": login["csrf_token"]},
            json={"card_hash": card["card_hash"]},
        )
        assert committed.json()["decision"] == "ALLOW"
        event = client.get("/api/v1/audit-events?limit=1").json()[0]
        assert event["decision"] == "ALLOW"
        assert event["metadata"]["change_reason_code"] == "PROJECT_COMPLETED"
        assert client.get("/api/v1/status").json()["audit_chain"]["valid"] is True


def test_every_code_fits_the_reference_table_rule() -> None:
    # Mirrors the CHECK on change_reasons.code; a code outside it stops startup.
    for code in CHANGE_REASON_CODES:
        assert re.fullmatch(r"[A-Z_]{1,40}", code), code


def test_form_offers_every_code_and_versions_its_assets(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        page = client.get("/request").text
    for code in AGREED_CODES:
        actions = " ".join(CHANGE_REASON_ACTIONS[code])
        assert f'<option value="{code}" data-actions="{actions}">' in page
    assert "서버를 다시 시작하세요" not in page
    assert re.search(r'/static/request\.js\?v=[0-9a-f]{12}"', page)
    assert re.search(r'/static/app\.css\?v=[0-9a-f]{12}"', page)


def test_store_rejects_codes_outside_the_reference_table(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    with store.read() as connection:
        listed = {row[0] for row in connection.execute("SELECT code FROM change_reasons")}
    assert set(AGREED_CODES) <= listed
    request = {
        "request_id": "req-bad",
        "work_order_id": "WO-2026-001",
        "sanitized_reason": "business need",
        "reason_sha256": "a" * 64,
        "datamark": "UNTRUSTED_REASON",
    }
    with pytest.raises(sqlite3.IntegrityError):
        store.save_request(change_reason_code="ADMIN_OVERRIDE", **request)
    for missing in (None, ""):
        with pytest.raises(ValueError):
            store.save_request(change_reason_code=missing, **request)
    assert store.table_counts()["requests"] == 0


def test_malformed_new_code_stops_startup_instead_of_being_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(database, "CHANGE_REASON_CODES", (*AGREED_CODES, "ISO27001_AUDIT"))
    with pytest.raises(sqlite3.IntegrityError):
        SQLiteStore(tmp_path / "accessguard.db").initialize()


def build_schema_1(path: Path) -> SQLiteStore:
    """Build the database exactly as schema-1 code did, with one stored request."""

    store = SQLiteStore(path)
    with store.connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        SQLiteStore._apply_migration(connection, 1)
        connection.execute("PRAGMA user_version = 1")
        connection.commit()
        SQLiteStore._seed(connection, database.DEFAULT_APPROVAL_SECRET)
        connection.execute(
            """INSERT INTO requests
               (request_id, work_order_id, sanitized_reason, reason_sha256, datamark, received_at)
               VALUES ('req-old', 'WO-2026-001', 'business need', ?, 'UNTRUSTED', 'then')""",
            ("a" * 64,),
        )
    return store


def test_status_counts_work_on_a_database_not_yet_migrated(tmp_path: Path) -> None:
    counts = build_schema_1(tmp_path / "legacy.db").table_counts()
    assert counts["requests"] == 1
    assert "change_reasons" not in counts


def test_half_applied_migration_2_completes_on_the_next_start(tmp_path: Path) -> None:
    store = build_schema_1(tmp_path / "legacy.db")
    with store.connect() as connection:
        # As if a crash hit migration 2 right after its first statement.
        connection.execute("CREATE TABLE change_reasons (code TEXT PRIMARY KEY)")
    store.initialize()
    assert store.schema_version() == 3
    with store.read() as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(requests)")}
    assert "change_reason_code" in columns


def test_schema_1_database_migrates_and_keeps_old_requests_unlabelled(tmp_path: Path) -> None:
    store = build_schema_1(tmp_path / "legacy.db")
    assert store.schema_version() == 1

    store.initialize()
    backups = list(tmp_path.glob("legacy.db-schema1-backup-*"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as copy:
        assert copy.execute("PRAGMA user_version").fetchone()[0] == 1
        assert copy.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 1
    store.initialize()
    assert len(list(tmp_path.glob("legacy.db-schema1-backup-*"))) == 1
    assert store.schema_version() == 3
    with store.read() as connection:
        old = connection.execute(
            "SELECT change_reason_code FROM requests WHERE request_id = 'req-old'"
        ).fetchone()[0]
        versions = [row[0] for row in connection.execute("SELECT version FROM schema_migrations")]
        listed = {row[0] for row in connection.execute("SELECT code FROM change_reasons")}
    assert old is None
    assert versions == [1, 2, 3]
    assert set(AGREED_CODES) <= listed
