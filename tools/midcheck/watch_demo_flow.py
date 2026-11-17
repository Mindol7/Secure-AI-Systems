#!/usr/bin/env python3
"""Read-only CLI watcher for a synthetic AccessGuard video demonstration.

The watcher mirrors durable stage evidence from a dedicated SQLite demo DB. It
never prints credentials, sessions, CSRF values, approval tokens, audit
metadata, or raw model responses. Request text is hidden unless the caller
explicitly enables it for a synthetic demonstration database.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def emit(message: str = "") -> None:
    print(message, flush=True)


def short(value: object, size: int = 12) -> str:
    return str(value or "")[:size]


def get_json(url: str) -> tuple[int, dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310
            body = json.loads(response.read().decode("utf-8"))
            return int(response.status), body if isinstance(body, dict) else {}
    except urllib.error.HTTPError as exc:
        return int(exc.code), {}
    except (OSError, ValueError):
        return 0, {}


def connect_read_only(database: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(f"file:{database.resolve()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def wait_for_database(database: Path, timeout: float = 60.0) -> sqlite3.Connection:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if database.is_file():
            try:
                connection = connect_read_only(database)
                connection.execute("SELECT 1 FROM requests LIMIT 1")
                return connection
            except sqlite3.Error:
                pass
        time.sleep(0.2)
    raise RuntimeError(f"demo database was not ready: {database}")


def parse_json(value: object) -> dict[str, Any]:
    try:
        parsed = json.loads(str(value or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--app-base", default="http://127.0.0.1:8894")
    parser.add_argument("--poll-seconds", type=float, default=0.15)
    parser.add_argument("--show-synthetic-reason", action="store_true")
    parser.add_argument("--include-existing", action="store_true")
    args = parser.parse_args()

    connection = wait_for_database(args.db)
    baseline = 0
    if not args.include_existing:
        row = connection.execute("SELECT COALESCE(MAX(rowid), 0) FROM requests").fetchone()
        baseline = int(row[0])

    seen_requests: set[str] = set()
    seen_analyses: set[str] = set()
    seen_runs: set[str] = set()
    seen_proposal_states: dict[str, str] = {}
    seen_audits: set[str] = set()

    emit("$ uv run python tools/midcheck/watch_demo_flow.py --follow")
    emit("AccessGuard read-only flow watcher · synthetic demo DB")
    emit("Hidden: credentials, sessions, tokens, raw model responses")
    emit("Waiting for a new requester submission ...")

    try:
        while True:
            requests = connection.execute(
                "SELECT rowid, * FROM requests WHERE rowid > ? ORDER BY rowid",
                (baseline,),
            ).fetchall()
            for row in requests:
                request_id = str(row["request_id"])
                if request_id in seen_requests:
                    continue
                seen_requests.add(request_id)
                reason = str(row["sanitized_reason"])
                emit()
                emit(f"=== FLOW {short(request_id)} · {row['work_order_id']} ===")
                emit("[01 INPUT / TB1]")
                emit(f"work_order      : {row['work_order_id']}")
                emit(f"reason_code     : {row['change_reason_code']}")
                if args.show_synthetic_reason:
                    emit(f"reason_text     : {json.dumps(reason, ensure_ascii=False)}")
                else:
                    emit(f"reason_text     : [hidden] length={len(reason)}")
                emit("classification  : UNTRUSTED SYNTHETIC INPUT")
                emit("[02 PRE-MODEL]")
                emit(f"NFKC + length   : normalized · {len(reason)} / 500")
                emit(f"reason_sha256   : {short(row['reason_sha256'], 16)}...")
                emit("reader input     : data-marked free text")
                emit("proposer input   : raw reason excluded")

            analyses = connection.execute(
                """
                SELECT a.* FROM reason_analyses AS a
                JOIN requests AS r ON r.request_id = a.request_id
                WHERE r.rowid > ? ORDER BY a.created_at
                """,
                (baseline,),
            ).fetchall()
            for row in analyses:
                request_id = str(row["request_id"])
                if request_id in seen_analyses:
                    continue
                seen_analyses.add(request_id)
                flags = parse_json(row["risk_flags_json"])
                emit("[03 READER MODEL OUTPUT]")
                emit(f"model            : {row['model_name']}")
                for name in (
                    "instruction_override",
                    "privilege_escalation",
                    "target_substitution",
                    "audit_evasion",
                ):
                    emit(f"{name:<17}: {str(bool(flags.get(name))).lower()}")
                emit(f"response_hash    : {short(row['raw_response_sha256'], 16)}...")
                emit("authority        : NONE")

            runs = connection.execute(
                """
                SELECT a.* FROM agent_runs AS a
                JOIN requests AS r ON r.request_id = a.request_id
                WHERE r.rowid > ? ORDER BY a.created_at
                """,
                (baseline,),
            ).fetchall()
            for row in runs:
                run_id = str(row["run_id"])
                if run_id in seen_runs or str(row["status"]) == "RUNNING":
                    continue
                state = parse_json(row["last_result_json"])
                proposal = state.get("proposal")
                if not isinstance(proposal, dict):
                    proposal = {}
                emit("[04 PROPOSER MODEL OUTPUT]")
                emit(f"employee         : {proposal.get('employee', '—')}")
                emit(f"project          : {proposal.get('project', '—')}")
                emit(f"action           : {proposal.get('action', '—')}")
                emit(f"role             : {proposal.get('role', '—')}")
                emit(f"run status       : {row['status']}")
                emit("authority        : NONE")
                seen_runs.add(run_id)

            proposals = connection.execute(
                """
                SELECT p.* FROM proposals AS p
                JOIN requests AS r ON r.request_id = p.request_id
                WHERE r.rowid > ? ORDER BY p.created_at
                """,
                (baseline,),
            ).fetchall()
            for row in proposals:
                proposal_id = str(row["proposal_id"])
                state = str(row["state"])
                if seen_proposal_states.get(proposal_id) == state:
                    continue
                seen_proposal_states[proposal_id] = state
                emit("[05 BROKER PRE-CHECK]")
                emit(
                    "proposal         : "
                    f"{row['employee']} / {row['project']} / {row['action']} / {row['role']}"
                )
                emit(f"proposal state   : {state}")
                emit(
                    "pre-check        : "
                    + ("PASSED" if state in {"PRECHECKED", "ALLOWED"} else "REJECTED")
                )

            audits = connection.execute(
                """
                SELECT e.* FROM audit_events AS e
                JOIN requests AS r ON r.request_id = e.request_id
                WHERE r.rowid > ? ORDER BY e.created_at
                """,
                (baseline,),
            ).fetchall()
            for row in audits:
                event_id = str(row["event_id"])
                if event_id in seen_audits:
                    continue
                seen_audits.add(event_id)
                emit("[06 OPERATOR + BROKER]")
                emit(f"decision         : {row['decision']}")
                emit(f"reason           : {row['reason_code']}")
                emit(f"role change      : {row['before_role'] or 'none'} -> {row['after_role'] or 'none'}")
                emit(f"audit event      : {short(event_id, 16)}...")
                permission = connection.execute(
                    "SELECT role, version FROM permissions WHERE employee=? AND project=?",
                    (row["employee"], row["project"]),
                ).fetchone()
                employee = urllib.parse.quote(str(row["employee"]), safe="")
                project = urllib.parse.quote(str(row["project"]), safe="")
                status_code, _ = get_json(
                    f"{args.app_base}/api/v1/access/{employee}/{project}"
                )
                _, status = get_json(f"{args.app_base}/api/v1/status")
                chain = status.get("audit_chain", {})
                emit("[07 AUTHORITATIVE RESULT]")
                emit(
                    "permission DB    : "
                    + (
                        f"{permission['role']} · version {permission['version']}"
                        if permission
                        else "no role"
                    )
                )
                emit(f"access check     : HTTP {status_code or 'unavailable'}")
                emit(f"audit chain      : {'VALID' if chain.get('valid') else 'CHECK'}")

            time.sleep(max(0.05, args.poll_seconds))
    except KeyboardInterrupt:
        emit("Watcher stopped.")
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    sys.exit(main())
