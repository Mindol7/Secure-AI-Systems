"""v1.1 patch for red-team observation D4: a restart ends earlier operator sessions.

The operator credential is read only when the server starts, so changing it
needs a restart. A session left from before the restart must no longer read the
queue, open a card, confirm or log out, and a fresh login must work. Near
variants: a restart with the same credential, a rotated credential, a confirm
that also sends the old CSRF token, a session that had already ended, and
repeated calls.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from accessguard.app import SESSION_COOKIE, create_app
from accessguard.approval.session import SessionError, SessionService
from accessguard.config import REPOSITORY_ROOT, Settings
from accessguard.store import SQLiteStore

OLD_PASSWORD = "d4-before-rotation"
NEW_PASSWORD = "d4-after-rotation"
REASON = "Bob joins the Project A review this week and needs read access."


def _settings(tmp_path: Path, password: str = OLD_PASSWORD) -> Settings:
    return Settings(
        database_path=tmp_path / "accessguard.db",
        policy_path=REPOSITORY_ROOT / "config" / "policy.json",
        budget_path=REPOSITORY_ROOT / "config" / "budgets.yaml",
        monitor_path=REPOSITORY_ROOT / "config" / "monitor_rules.yaml",
        model_lock_path=REPOSITORY_ROOT / "config" / "model.lock.json",
        model_mode="fake",
        approval_hmac_key="a" * 40,
        approver_signing_key="w" * 40,
        agent_api_token="t" * 40,
        operator_id="operator1",
        operator_password=password,
    )


def _login(client: TestClient, password: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/session/login",
        json={"operator_id": "operator1", "password": password},
    )
    assert response.status_code == 200
    return response.json()


def _cookie(session_token: str) -> dict[str, str]:
    return {"Cookie": f"{SESSION_COOKIE}={session_token}"}


def test_restart_ends_a_session_from_the_earlier_run(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = _settings(tmp_path)
    with caplog.at_level(logging.WARNING, logger="accessguard.app"):
        first_app = create_app(settings)
    assert "operator session" not in caplog.text  # a new database has none
    with TestClient(first_app) as first:
        _login(first, OLD_PASSWORD)
        assert first.get("/api/v1/operator/proposals").status_code == 200
        leaked = first.cookies.get(SESSION_COOKIE)
    assert leaked

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="accessguard.app"):
        restarted = create_app(settings)
    assert "ended 1 operator session(s)" in caplog.text

    with TestClient(restarted) as client:
        refused = client.get("/api/v1/operator/proposals", headers=_cookie(leaked))
        assert refused.status_code == 401
        assert refused.json()["detail"] == "expired session"
        _login(client, OLD_PASSWORD)
        assert client.get("/api/v1/operator/proposals").status_code == 200


def test_rotation_ends_a_leaked_session_before_it_can_confirm(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as first:
        run = first.post(
            "/api/v1/runs",
            headers={"X-AccessGuard-Agent-Token": "t" * 40},
            json={
                "work_order_id": "WO-2026-001",
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": REASON,
            },
        )
        assert run.status_code == 200
        assert run.json()["precheck"]["allowed"] is True
        proposal_id = run.json()["proposal_id"]
        leaked_login = _login(first, OLD_PASSWORD)
        card = first.get(f"/api/v1/proposals/{proposal_id}/approval-card").json()
        leaked = first.cookies.get(SESSION_COOKIE)

    with TestClient(create_app(_settings(tmp_path, NEW_PASSWORD))) as client:
        store = client.app.state.store
        before = store.table_counts()
        stolen = {**_cookie(leaked), "X-CSRF-Token": leaked_login["csrf_token"]}

        confirm = client.post(
            f"/api/v1/proposals/{proposal_id}/confirm",
            headers=stolen,
            json={"card_hash": card["card_hash"]},
        )
        assert confirm.status_code == 400
        assert confirm.json()["detail"] == "expired session"
        card_view = client.get(
            f"/api/v1/proposals/{proposal_id}/approval-card", headers=_cookie(leaked)
        )
        assert card_view.status_code == 400
        queue = client.get("/api/v1/operator/proposals", headers=_cookie(leaked))
        assert queue.status_code == 401
        assert client.post("/api/v1/session/logout", headers=stolen).status_code == 401
        assert store.table_counts() == before
        assert store.get_permission("Bob", "Project A") is None

        old_password = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": OLD_PASSWORD},
        )
        assert old_password.status_code == 401
        fresh = _login(client, NEW_PASSWORD)
        card = client.get(f"/api/v1/proposals/{proposal_id}/approval-card").json()
        committed = client.post(
            f"/api/v1/proposals/{proposal_id}/confirm",
            headers={"X-CSRF-Token": fresh["csrf_token"]},
            json={"card_hash": card["card_hash"]},
        )
        assert committed.json()["decision"] == "ALLOW"
        assert store.get_permission("Bob", "Project A") == ("viewer", 1)


def test_expire_all_ends_open_sessions_and_keeps_earlier_expiries(tmp_path: Path) -> None:
    start = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
    now = [start]
    store = SQLiteStore(tmp_path / "accessguard.db")
    store.initialize()
    sessions = SessionService(store, clock=lambda: now[0])
    open_session = sessions.create("operator1")
    logged_out = sessions.create("operator1")
    sessions.revoke(logged_out.session_token)

    now[0] = start + timedelta(minutes=5)
    assert sessions.expire_all() == 1
    with pytest.raises(SessionError, match="expired session"):
        sessions.validate(open_session.session_token)

    def expiry(session_token: str) -> datetime:
        session_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        with store.read() as connection:
            row = connection.execute(
                "SELECT expires_at FROM operator_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
        return datetime.fromisoformat(str(row["expires_at"]))

    assert expiry(open_session.session_token) == now[0]
    assert expiry(logged_out.session_token) == start  # the logout time stays on record

    fresh = sessions.create("operator1")
    assert sessions.validate(fresh.session_token).operator_id == "operator1"
    assert sessions.expire_all() == 1
    assert sessions.expire_all() == 0
