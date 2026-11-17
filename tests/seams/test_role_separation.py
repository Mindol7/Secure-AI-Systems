from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from accessguard.app import create_app
from accessguard.config import REPOSITORY_ROOT, Settings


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


def test_role_pages_do_not_mix_controls(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        landing = client.get("/").text
        requester = client.get("/request").text
        operator = client.get("/operator").text

    for path in ('href="/request"', 'href="/operator"', 'href="/monitor"'):
        assert path in landing
    for forbidden in ("request-form", "operator-password", "confirm-button", "run-json"):
        assert forbidden not in landing

    assert 'id="request-form"' in requester
    assert 'id="reason"' in requester
    for forbidden in ("operator-password", "confirm-button", "run-json", "risk-flags"):
        assert forbidden not in requester

    assert 'id="login-form"' in operator
    assert 'id="proposal-queue"' in operator
    assert 'id="confirm-button"' in operator
    for forbidden in ('id="reason"', 'id="work-order"', "run-json", "risk-flags"):
        assert forbidden not in operator


def test_safe_request_handoff_to_authenticated_operator(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        assert client.get("/api/v1/operator/proposals").status_code == 401
        order = client.get("/api/v1/work-orders").json()[0]
        detailed = client.post(
            "/api/v1/runs",
            json={
                "work_order_id": order["work_order_id"],
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": "Approved temporary project access.",
            },
        )
        assert detailed.status_code == 401
        assert client.get("/api/v1/traces/run-unknown").status_code == 401
        response = client.post(
            "/api/v1/request-submissions",
            json={
                "work_order_id": order["work_order_id"],
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": "Approved temporary project access.",
            },
        )
        assert response.status_code == 200
        receipt = response.json()
        assert set(receipt) == {
            "request_id",
            "status",
            "submitted_at",
            "operator_review_ready",
        }
        assert receipt["status"] == "PENDING_OPERATOR_REVIEW"
        assert receipt["operator_review_ready"] is True
        serialized_receipt = json.dumps(receipt, sort_keys=True)
        for forbidden in ("risk_flags", "proposal", "observations", "model", "reason_text"):
            assert forbidden not in serialized_receipt

        refreshed = client.get(
            f"/api/v1/request-submissions/{receipt['request_id']}"
        )
        assert refreshed.status_code == 200
        assert refreshed.json()["status"] == "PENDING_OPERATOR_REVIEW"

        login = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": "accessguard"},
        )
        assert login.status_code == 200
        queue = client.get("/api/v1/operator/proposals")
        assert queue.status_code == 200
        proposals = queue.json()["proposals"]
        assert len(proposals) == 1
        proposal = proposals[0]
        assert set(proposal) == {
            "proposal_id",
            "request_id",
            "work_order_id",
            "employee",
            "project",
            "action",
            "proposed_role",
            "approved_role",
            "created_at",
            "state",
        }
        assert proposal["state"] == "PRECHECKED"
        serialized_queue = json.dumps(queue.json(), sort_keys=True)
        for forbidden in (
            "sanitized_reason",
            "datamark",
            "reason_sha256",
            "model_digest",
            "session_hash",
            "token",
        ):
            assert forbidden not in serialized_queue

        card = client.get(
            f"/api/v1/proposals/{proposal['proposal_id']}/approval-card"
        )
        assert card.status_code == 200
        committed = client.post(
            f"/api/v1/proposals/{proposal['proposal_id']}/confirm",
            headers={"X-CSRF-Token": login.json()["csrf_token"]},
            json={"card_hash": card.json()["card_hash"]},
        )
        assert committed.status_code == 200
        assert committed.json()["decision"] == "ALLOW"
        assert client.get("/api/v1/operator/proposals").json()["proposals"] == []
        final_status = client.get(
            f"/api/v1/request-submissions/{receipt['request_id']}"
        ).json()
        assert final_status["status"] == "COMPLETED"
        logout = client.post(
            "/api/v1/session/logout",
            headers={"X-CSRF-Token": login.json()["csrf_token"]},
        )
        assert logout.status_code == 204
        assert client.get("/api/v1/operator/proposals").status_code == 401


def test_committing_one_duplicate_closes_every_sibling_proposal(tmp_path: Path) -> None:
    with TestClient(create_app(settings(tmp_path))) as client:
        order = client.get("/api/v1/work-orders").json()[0]
        payload = {
            "work_order_id": order["work_order_id"],
            "change_reason_code": "TEMP_PROJECT",
            "reason_text": "Approved temporary project access.",
        }
        first = client.post("/api/v1/request-submissions", json=payload).json()
        second = client.post("/api/v1/request-submissions", json=payload).json()

        login = client.post(
            "/api/v1/session/login",
            json={"operator_id": "operator1", "password": "accessguard"},
        ).json()
        proposals = client.get("/api/v1/operator/proposals").json()["proposals"]
        assert len(proposals) == 2

        selected_id = proposals[0]["proposal_id"]
        card = client.get(f"/api/v1/proposals/{selected_id}/approval-card").json()
        committed = client.post(
            f"/api/v1/proposals/{selected_id}/confirm",
            headers={"X-CSRF-Token": login["csrf_token"]},
            json={"card_hash": card["card_hash"]},
        )
        assert committed.json()["decision"] == "ALLOW"
        assert client.get("/api/v1/operator/proposals").json()["proposals"] == []

        statuses = {
            client.get(f"/api/v1/request-submissions/{receipt['request_id']}")
            .json()["status"]
            for receipt in (first, second)
        }
        assert statuses == {"COMPLETED", "NOT_QUEUED"}


class ExplodingModel:
    model_name = "exploding-test-model"
    model_digest = "test"

    def generate_json(self, **_: object) -> object:
        raise RuntimeError("INTERNAL-PATH /secret/model-output")


def test_public_submission_hides_internal_model_errors(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path), model_client=ExplodingModel())
    with TestClient(app) as client:
        order = client.get("/api/v1/work-orders").json()[0]
        response = client.post(
            "/api/v1/request-submissions",
            json={
                "work_order_id": order["work_order_id"],
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": "Approved temporary project access.",
            },
        )

    assert response.status_code == 502
    assert response.json() == {"detail": "request analysis could not be completed"}
    assert "INTERNAL-PATH" not in response.text
