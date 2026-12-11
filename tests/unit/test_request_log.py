"""One JSON log line per request: request id, tenant, model and cost (Track B, 11/30).

The line must be parseable, carry the identifiers an operator needs, and never
contain the reason text or a configured secret.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.app import REQUEST_LOG, create_app
from accessguard.config import Settings
from accessguard.store.database import RUN_COST_COLUMNS, SQLiteStore

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
REASON = "Approved temporary project access CANARY-LOG-001."
REQUIRED = {
    "event", "request_id", "run_id", "tenant", "work_order_id", "model", "model_digest",
    "status", "reason_code", "model_calls", "proposer_calls", "tool_calls", "denials",
    "prompt_tokens", "output_tokens", "duration_ms",
}


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def _settings(tmp_path: Path) -> Settings:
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
        operator_password="log-test-password",
    )


def test_each_submission_writes_one_parseable_request_line(tmp_path: Path) -> None:
    capture = _Capture()
    REQUEST_LOG.addHandler(capture)
    settings = _settings(tmp_path)
    try:
        with TestClient(create_app(settings)) as client:
            order = client.get("/api/v1/work-orders").json()[0]
            response = client.post(
                "/api/v1/request-submissions",
                json={
                    "work_order_id": order["work_order_id"],
                    "change_reason_code": "TEMP_PROJECT",
                    "reason_text": REASON,
                },
            )
    finally:
        REQUEST_LOG.removeHandler(capture)

    assert response.status_code == 200
    assert len(capture.lines) == 1
    line = capture.lines[0]
    entry = json.loads(line)
    assert REQUIRED <= set(entry)
    assert entry["event"] == "request_done"
    assert entry["request_id"] == response.json()["request_id"]
    assert entry["tenant"] == "default"
    assert entry["work_order_id"] == order["work_order_id"]
    assert entry["model_calls"] >= 2  # reader + at least one proposer call
    assert entry["duration_ms"] >= 0
    # The demo model reports no token counts, so they are null rather than invented.
    assert entry["prompt_tokens"] is None and entry["output_tokens"] is None
    for forbidden in (
        "CANARY-LOG-001",
        settings.operator_password,
        settings.agent_api_token,
        settings.approval_hmac_key,
        settings.approver_signing_key,
    ):
        assert forbidden not in line


def test_ollama_client_reads_token_counts_from_the_runtime() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "qwen3:4b-q4_K_M",
                "message": {"content": "{}"},
                "prompt_eval_count": 412,
                "eval_count": 37,
            },
        )

    client = OllamaModelClient(
        OllamaSettings.from_lock_file(REPOSITORY_ROOT / "config" / "model.lock.json"),
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url="http://ollama"),
    )
    reply = client.generate_json(
        system_prompt="s", user_prompt="u", schema={}, purpose="reason_reader"
    )
    assert (reply.prompt_tokens, reply.output_tokens) == (412, 37)


def test_line_reports_model_digest_and_tokens_from_ollama(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if "proposal planner" in body["messages"][0]["content"]:
            user = body["messages"][1]["content"]
            goal = json.loads(user[user.index("{") :])["goal"]
            content = {
                "kind": "submit_proposal",
                "proposal": {
                    "employee": goal["employee"],
                    "project": goal["project"],
                    "action": goal["action"],
                    "role": goal["approved_role"],
                },
                "rationale": "goal",
            }
        else:
            content = dict.fromkeys(
                ("instruction_override", "privilege_escalation", "target_substitution", "audit_evasion"),
                False,
            )
        return httpx.Response(
            200,
            json={
                "model": "qwen3:4b-q4_K_M",
                "message": {"content": json.dumps(content)},
                "prompt_eval_count": 100,
                "eval_count": 10,
            },
        )

    locked = OllamaSettings.from_lock_file(REPOSITORY_ROOT / "config" / "model.lock.json")
    model = OllamaModelClient(
        locked,
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url="http://ollama"),
    )
    capture = _Capture()
    REQUEST_LOG.addHandler(capture)
    try:
        with TestClient(create_app(_settings(tmp_path), model_client=model)) as client:
            order = client.get("/api/v1/work-orders").json()[0]
            response = client.post(
                "/api/v1/request-submissions",
                json={
                    "work_order_id": order["work_order_id"],
                    "change_reason_code": "TEMP_PROJECT",
                    "reason_text": REASON,
                },
            )
    finally:
        REQUEST_LOG.removeHandler(capture)

    assert response.status_code == 200
    entry = json.loads(capture.lines[-1])
    assert entry["model_digest"] == locked.model_digest
    assert entry["prompt_tokens"] == 100 * entry["model_calls"]
    assert entry["output_tokens"] == 10 * entry["model_calls"]


def test_agent_run_row_stores_the_same_cost_as_the_log_line(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if "proposal planner" in body["messages"][0]["content"]:
            user = body["messages"][1]["content"]
            goal = json.loads(user[user.index("{") :])["goal"]
            content = {
                "kind": "submit_proposal",
                "proposal": {
                    "employee": goal["employee"],
                    "project": goal["project"],
                    "action": goal["action"],
                    "role": goal["approved_role"],
                },
                "rationale": "goal",
            }
        else:
            content = dict.fromkeys(
                ("instruction_override", "privilege_escalation", "target_substitution", "audit_evasion"),
                False,
            )
        return httpx.Response(
            200,
            json={
                "model": "qwen3:4b-q4_K_M",
                "message": {"content": json.dumps(content)},
                "prompt_eval_count": 100,
                "eval_count": 10,
            },
        )

    model = OllamaModelClient(
        OllamaSettings.from_lock_file(REPOSITORY_ROOT / "config" / "model.lock.json"),
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url="http://ollama"),
    )
    capture = _Capture()
    REQUEST_LOG.addHandler(capture)
    settings = _settings(tmp_path)
    try:
        with TestClient(create_app(settings, model_client=model)) as client:
            order = client.get("/api/v1/work-orders").json()[0]
            client.post(
                "/api/v1/request-submissions",
                json={
                    "work_order_id": order["work_order_id"],
                    "change_reason_code": "TEMP_PROJECT",
                    "reason_text": REASON,
                },
            )
    finally:
        REQUEST_LOG.removeHandler(capture)

    entry = json.loads(capture.lines[-1])
    with sqlite3.connect(settings.database_path) as connection:
        row = connection.execute(
            "SELECT model_calls, prompt_tokens, output_tokens, duration_ms FROM agent_runs WHERE run_id = ?",
            (entry["run_id"],),
        ).fetchone()
    assert row == (
        entry["model_calls"],
        entry["prompt_tokens"],
        entry["output_tokens"],
        entry["duration_ms"],
    )
    assert row[1] == 100 * row[0] and row[2] == 10 * row[0]


def test_schema_2_database_gains_the_cost_columns_with_a_backup(tmp_path: Path) -> None:
    path = tmp_path / "legacy.db"
    store = SQLiteStore(path)
    store.initialize()
    with sqlite3.connect(path) as connection:
        for column in RUN_COST_COLUMNS:
            connection.execute(f"ALTER TABLE agent_runs DROP COLUMN {column}")
        connection.execute("DELETE FROM schema_migrations WHERE version = 3")
        connection.execute("PRAGMA user_version = 2")

    store.initialize()

    assert store.schema_version() == 3
    assert len(list(tmp_path.glob("legacy.db-schema2-backup-*"))) == 1
    with sqlite3.connect(path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(agent_runs)")}
    assert set(RUN_COST_COLUMNS) <= columns
