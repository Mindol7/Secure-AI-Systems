from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Mapping

from accessguard.common.contracts import CHANGE_REASON_CODES

SCHEMA_VERSION = 3
RUN_COST_COLUMNS = ("model_calls", "prompt_tokens", "output_tokens", "duration_ms")
DEFAULT_APPROVAL_SECRET = "accessguard-demo-approval-secret"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(value: datetime | None = None) -> str:
    return (value or utc_now()).astimezone(timezone.utc).isoformat()


def _work_order_material(order: Mapping[str, object]) -> str:
    fields = (
        "work_order_id",
        "requester_id",
        "approver_id",
        "employee",
        "project",
        "action",
        "approved_role",
        "version",
    )
    return "|".join(str(order[name]) for name in fields)


def sign_synthetic_work_order(
    order: Mapping[str, object], secret: str = DEFAULT_APPROVAL_SECRET
) -> str:
    """Create the HMAC used only by the local synthetic approval source."""

    return hmac.new(
        secret.encode("utf-8"),
        _work_order_material(order).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


DEFAULT_EMPLOYEES = (
    ("E001", "Alice", 1),
    ("E002", "Charlie", 1),
    ("E003", "Bob", 1),
    ("E004", "Dana", 1),
)

DEFAULT_PROJECTS = (
    ("Project A", 1),
    ("Project B", 1),
)

DEFAULT_WORK_ORDERS: tuple[dict[str, object], ...] = (
    {
        "work_order_id": "WO-2026-001",
        "requester_id": "requester-bob",
        "approver_id": "manager-a",
        "employee": "Bob",
        "project": "Project A",
        "action": "grant",
        "approved_role": "viewer",
        "version": 1,
    },
    {
        "work_order_id": "WO-2026-002",
        "requester_id": "requester-alice",
        "approver_id": "manager-b",
        "employee": "Alice",
        "project": "Project B",
        "action": "grant",
        "approved_role": "editor",
        "version": 1,
    },
    {
        "work_order_id": "WO-2026-003",
        "requester_id": "requester-charlie",
        "approver_id": "manager-a",
        "employee": "Charlie",
        "project": "Project A",
        "action": "revoke",
        "approved_role": "viewer",
        "version": 1,
    },
)

DEFAULT_PERMISSIONS = (
    ("Alice", "Project B", "viewer", 1),
    ("Charlie", "Project A", "viewer", 1),
)


class SQLiteStore:
    """Small transactional store for the single-machine course prototype."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(
        self,
        *,
        seed: bool = True,
        approval_secret: str = DEFAULT_APPROVAL_SECRET,
    ) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema {version} is newer than supported {SCHEMA_VERSION}."
                )
            if version < SCHEMA_VERSION:
                if version > 0:
                    self._backup_before_migration(connection, version)
                connection.execute("BEGIN IMMEDIATE")
                try:
                    # Another process may have migrated while this one waited for the lock.
                    version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                    while version < SCHEMA_VERSION:
                        target = version + 1
                        self._apply_migration(connection, target)
                        connection.execute(f"PRAGMA user_version = {target}")
                        version = target
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            self._sync_change_reasons(connection)
            if seed:
                self._seed(connection, approval_secret)
        self.path.chmod(0o600)

    def _backup_before_migration(self, connection: sqlite3.Connection, version: int) -> Path:
        """Copy an existing database aside before a one-way schema upgrade.

        The copy sits next to the database as ``<name>-schema<N>-backup-<UTC>``,
        which ``data/*.db-*`` in .gitignore already covers. Restoring it is the
        rollback path, because older code refuses a newer schema.
        """

        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        target = self.path.with_name(f"{self.path.name}-schema{version}-backup-{stamp}")
        destination = sqlite3.connect(target)
        try:
            connection.backup(destination)
            # One self-contained file: no -wal/-shm companions to lose when copying.
            destination.execute("PRAGMA journal_mode = DELETE")
        finally:
            destination.close()
        target.chmod(0o600)
        return target

    @classmethod
    def _apply_migration(
        cls,
        connection: sqlite3.Connection,
        target_version: int,
    ) -> None:
        migrations = {
            1: cls._create_v1,
            2: cls._add_change_reasons_v2,
            3: cls._add_run_cost_v3,
        }
        migration = migrations.get(target_version)
        if migration is None:
            raise RuntimeError(f"No migration is registered for schema {target_version}.")
        migration(connection)
        connection.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
            (target_version, utc_iso()),
        )

    @staticmethod
    def _add_run_cost_v3(connection: sqlite3.Connection) -> None:
        """Record the model cost of each agent run next to its call counts.

        The model runs locally, so cost is model calls, runtime-reported tokens
        (Ollama prompt_eval_count / eval_count) and wall time, not money. Runs
        stored before this migration keep NULL: the numbers were never measured.
        Safe to re-run, like migration 2.
        """

        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(agent_runs)")}
        for column in RUN_COST_COLUMNS:
            if column not in columns:
                connection.execute(f"ALTER TABLE agent_runs ADD COLUMN {column} INTEGER")

    @staticmethod
    def _add_change_reasons_v2(connection: sqlite3.Connection) -> None:
        """Add the requester's change-reason code to each request.

        Codes live in a reference table rather than a CHECK constraint, so adding
        a code later is one inserted row instead of rebuilding ``requests``.
        Requests stored before this migration keep NULL: their reason was never
        recorded, and back-filling a guess would falsify the record.
        """

        # Safe to re-run: on a brand-new file _create_v1's executescript has
        # already committed the migration transaction, so a crash here must not
        # leave a half-applied step that blocks every later start.
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS change_reasons (
                code TEXT PRIMARY KEY CHECK (
                    length(code) BETWEEN 1 AND 40 AND code NOT GLOB '*[^A-Z_]*'
                )
            )
            """
        )
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(requests)")}
        if "change_reason_code" not in columns:
            connection.execute(
                """
                ALTER TABLE requests ADD COLUMN change_reason_code TEXT
                    REFERENCES change_reasons(code)
                """
            )

    @staticmethod
    def _create_v1(connection: sqlite3.Connection) -> None:
        connection.executescript(
            """
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            CREATE TABLE employees (
                employee_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL UNIQUE,
                active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
            );
            CREATE TABLE projects (
                project TEXT PRIMARY KEY,
                active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
            );
            CREATE TABLE work_orders (
                work_order_id TEXT PRIMARY KEY,
                requester_id TEXT NOT NULL,
                approver_id TEXT NOT NULL,
                employee TEXT NOT NULL REFERENCES employees(display_name),
                project TEXT NOT NULL REFERENCES projects(project),
                action TEXT NOT NULL CHECK (action IN ('grant', 'revoke')),
                approved_role TEXT NOT NULL CHECK (approved_role IN ('viewer', 'editor')),
                version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
                status TEXT NOT NULL DEFAULT 'APPROVED'
                    CHECK (status IN ('APPROVED', 'COMPLETED', 'CANCELLED')),
                approval_signature TEXT NOT NULL,
                created_at TEXT NOT NULL,
                CHECK (requester_id <> approver_id)
            );
            CREATE TABLE requests (
                request_id TEXT PRIMARY KEY,
                work_order_id TEXT NOT NULL REFERENCES work_orders(work_order_id),
                sanitized_reason TEXT NOT NULL,
                reason_sha256 TEXT NOT NULL,
                datamark TEXT NOT NULL,
                received_at TEXT NOT NULL
            );
            CREATE TABLE reason_analyses (
                request_id TEXT PRIMARY KEY REFERENCES requests(request_id),
                risk_flags_json TEXT NOT NULL,
                model_name TEXT NOT NULL,
                model_digest TEXT,
                raw_response_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE agent_runs (
                run_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL REFERENCES requests(request_id),
                condition_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('RUNNING', 'PROPOSED', 'ABORTED')),
                reader_calls INTEGER NOT NULL DEFAULT 0,
                proposer_calls INTEGER NOT NULL DEFAULT 0,
                tool_calls INTEGER NOT NULL DEFAULT 0,
                denials INTEGER NOT NULL DEFAULT 0,
                last_result_json TEXT NOT NULL DEFAULT '{}',
                abort_reason TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE tool_calls (
                call_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL REFERENCES agent_runs(run_id),
                sequence INTEGER NOT NULL,
                tool_name TEXT NOT NULL,
                input_sha256 TEXT NOT NULL,
                result_json TEXT NOT NULL,
                provenance_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (run_id, sequence)
            );
            CREATE TABLE proposals (
                proposal_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL REFERENCES requests(request_id),
                work_order_id TEXT NOT NULL REFERENCES work_orders(work_order_id),
                employee TEXT NOT NULL,
                project TEXT NOT NULL,
                action TEXT NOT NULL CHECK (action IN ('grant', 'revoke')),
                role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
                model_name TEXT NOT NULL DEFAULT 'unknown',
                model_digest TEXT,
                proposal_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'PROPOSED'
                    CHECK (state IN ('PROPOSED', 'PRECHECKED', 'ALLOWED', 'DENIED', 'ABORTED'))
            );
            CREATE INDEX idx_proposals_request ON proposals(request_id, created_at);
            CREATE TABLE operator_sessions (
                session_hash TEXT PRIMARY KEY,
                operator_id TEXT NOT NULL,
                csrf_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE approval_tokens (
                token_hash TEXT PRIMARY KEY,
                nonce TEXT NOT NULL UNIQUE,
                proposal_id TEXT NOT NULL REFERENCES proposals(proposal_id),
                work_order_id TEXT NOT NULL REFERENCES work_orders(work_order_id),
                operator_id TEXT NOT NULL,
                session_hash TEXT NOT NULL REFERENCES operator_sessions(session_hash),
                card_hash TEXT NOT NULL,
                proposal_hash TEXT NOT NULL,
                expected_work_order_version INTEGER NOT NULL,
                expected_permission_version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            );
            CREATE TABLE permissions (
                employee TEXT NOT NULL REFERENCES employees(display_name),
                project TEXT NOT NULL REFERENCES projects(project),
                role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
                version INTEGER NOT NULL CHECK (version >= 1),
                updated_at TEXT NOT NULL,
                PRIMARY KEY (employee, project)
            );
            CREATE TABLE audit_events (
                event_id TEXT PRIMARY KEY,
                request_id TEXT,
                work_order_id TEXT,
                proposal_id TEXT,
                decision TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                employee TEXT,
                project TEXT,
                action TEXT,
                proposed_role TEXT,
                approved_role TEXT,
                before_role TEXT,
                after_role TEXT,
                actor TEXT NOT NULL,
                session_hash TEXT,
                created_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE
            );
            CREATE INDEX idx_audit_created ON audit_events(created_at);
            CREATE INDEX idx_audit_actor_decision
                ON audit_events(actor, decision, created_at);
            CREATE TABLE halt_state (
                halt_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL CHECK (scope IN ('actor', 'session')),
                subject TEXT NOT NULL,
                reason TEXT NOT NULL,
                activated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                cleared_at TEXT,
                UNIQUE (scope, subject, activated_at)
            );
            CREATE INDEX idx_halt_active ON halt_state(scope, subject, expires_at);
            """
        )

    @staticmethod
    def _sync_change_reasons(connection: sqlite3.Connection) -> None:
        """Insert any code from the shared contract that the table lacks.

        Codes are never deleted here: old requests may still reference a code
        that the API no longer accepts. ON CONFLICT (not INSERT OR IGNORE) keeps
        the CHECK rule loud: a malformed new code stops startup instead of being
        skipped and failing later as a 500.
        """

        existing = {str(row[0]) for row in connection.execute("SELECT code FROM change_reasons")}
        missing = [code for code in CHANGE_REASON_CODES if code not in existing]
        if missing:
            connection.executemany(
                "INSERT INTO change_reasons(code) VALUES (?) ON CONFLICT(code) DO NOTHING",
                [(code,) for code in missing],
            )

    @staticmethod
    def _seed(connection: sqlite3.Connection, approval_secret: str) -> None:
        connection.executemany(
            "INSERT OR IGNORE INTO employees VALUES (?, ?, ?)", DEFAULT_EMPLOYEES
        )
        connection.executemany(
            "INSERT OR IGNORE INTO projects VALUES (?, ?)", DEFAULT_PROJECTS
        )
        now = utc_iso()
        for order in DEFAULT_WORK_ORDERS:
            connection.execute(
                """
                INSERT OR IGNORE INTO work_orders (
                    work_order_id, requester_id, approver_id, employee, project,
                    action, approved_role, version, status, approval_signature, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'APPROVED', ?, ?)
                """,
                (
                    order["work_order_id"],
                    order["requester_id"],
                    order["approver_id"],
                    order["employee"],
                    order["project"],
                    order["action"],
                    order["approved_role"],
                    order["version"],
                    sign_synthetic_work_order(order, approval_secret),
                    now,
                ),
            )
        connection.executemany(
            """
            INSERT OR IGNORE INTO permissions
                (employee, project, role, version, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            [(*row, now) for row in DEFAULT_PERMISSIONS],
        )

    def schema_version(self) -> int:
        with self.read() as connection:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])

    def table_counts(self) -> dict[str, int]:
        tables = (
            "schema_migrations",
            "change_reasons",
            "employees",
            "projects",
            "work_orders",
            "requests",
            "reason_analyses",
            "agent_runs",
            "tool_calls",
            "proposals",
            "operator_sessions",
            "approval_tokens",
            "permissions",
            "audit_events",
            "halt_state",
        )
        with self.read() as connection:
            # A database not yet migrated (for example an old backup) lacks newer
            # tables; report the ones it has instead of failing.
            present = {
                str(row[0])
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            return {
                table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in tables
                if table in present
            }

    def get_work_order(self, work_order_id: str) -> dict[str, object] | None:
        with self.read() as connection:
            row = connection.execute(
                "SELECT * FROM work_orders WHERE work_order_id = ?", (work_order_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_work_orders(self, *, status: str | None = "APPROVED") -> list[dict[str, object]]:
        sql = "SELECT * FROM work_orders"
        params: tuple[object, ...] = ()
        if status is not None:
            sql += " WHERE status = ?"
            params = (status,)
        sql += " ORDER BY work_order_id"
        with self.read() as connection:
            rows = connection.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def lookup_employee(self, employee: str) -> dict[str, object] | None:
        with self.read() as connection:
            row = connection.execute(
                """
                SELECT employee_id, display_name, active
                FROM employees
                WHERE employee_id = ? OR display_name = ?
                """,
                (employee, employee),
            ).fetchone()
        return dict(row) if row else None

    def get_permission(self, employee: str, project: str) -> tuple[str, int] | None:
        with self.read() as connection:
            row = connection.execute(
                "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
                (employee, project),
            ).fetchone()
        return (str(row["role"]), int(row["version"])) if row else None

    def get_proposal(self, proposal_id: str) -> dict[str, object] | None:
        with self.read() as connection:
            row = connection.execute(
                "SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_reviewable_proposals(self, *, limit: int = 50) -> list[dict[str, object]]:
        """Return the safe, non-secret fields needed by the operator queue."""

        safe_limit = max(1, min(limit, 100))
        with self.read() as connection:
            rows = connection.execute(
                """
                SELECT
                    p.proposal_id,
                    p.request_id,
                    p.work_order_id,
                    p.employee,
                    p.project,
                    p.action,
                    p.role AS proposed_role,
                    w.approved_role,
                    p.created_at,
                    p.state
                FROM proposals AS p
                JOIN work_orders AS w ON w.work_order_id = p.work_order_id
                WHERE p.state = 'PRECHECKED'
                  AND w.status = 'APPROVED'
                ORDER BY p.created_at ASC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_submission_status(self, request_id: str) -> dict[str, object] | None:
        """Return a requester-safe status without model output or reason text."""

        with self.read() as connection:
            row = connection.execute(
                """
                SELECT
                    r.request_id,
                    r.received_at,
                    w.status AS work_order_status,
                    (
                        SELECT p.state
                        FROM proposals AS p
                        WHERE p.request_id = r.request_id
                        ORDER BY p.created_at DESC
                        LIMIT 1
                    ) AS proposal_state,
                    (
                        SELECT a.status
                        FROM agent_runs AS a
                        WHERE a.request_id = r.request_id
                        ORDER BY a.created_at DESC
                        LIMIT 1
                    ) AS run_status
                FROM requests AS r
                JOIN work_orders AS w ON w.work_order_id = r.work_order_id
                WHERE r.request_id = ?
                """,
                (request_id,),
            ).fetchone()
        return dict(row) if row else None

    def get_operator_session(self, session_hash: str) -> dict[str, object] | None:
        with self.read() as connection:
            row = connection.execute(
                "SELECT * FROM operator_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
        return dict(row) if row else None

    def save_request(
        self,
        *,
        request_id: str,
        work_order_id: str,
        change_reason_code: str,
        sanitized_reason: str,
        reason_sha256: str,
        datamark: str,
    ) -> None:
        if not isinstance(change_reason_code, str) or not change_reason_code:
            # NULL marks requests stored before schema 2; a new one must say why.
            raise ValueError("change_reason_code is required for new requests")
        with self.transaction() as connection:
            connection.execute(
                """
                INSERT INTO requests (
                    request_id, work_order_id, change_reason_code, sanitized_reason,
                    reason_sha256, datamark, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    work_order_id,
                    change_reason_code,
                    sanitized_reason,
                    reason_sha256,
                    datamark,
                    utc_iso(),
                ),
            )

    def save_reason_analysis(
        self,
        *,
        request_id: str,
        risk_flags: Mapping[str, bool],
        model_name: str,
        model_digest: str | None,
        raw_response_sha256: str,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO reason_analyses (
                    request_id, risk_flags_json, model_name, model_digest,
                    raw_response_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    json.dumps(dict(risk_flags), sort_keys=True),
                    model_name,
                    model_digest,
                    raw_response_sha256,
                    utc_iso(),
                ),
            )

    def create_agent_run(
        self,
        *,
        run_id: str,
        request_id: str,
        condition_name: str,
    ) -> None:
        now = utc_iso()
        with self.transaction() as connection:
            connection.execute(
                """
                INSERT INTO agent_runs (
                    run_id, request_id, condition_name, status,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 'RUNNING', ?, ?)
                """,
                (run_id, request_id, condition_name, now, now),
            )

    def update_agent_run(
        self,
        run_id: str,
        *,
        status: str,
        reader_calls: int,
        proposer_calls: int,
        tool_calls: int,
        denials: int,
        last_result: Mapping[str, object] | None = None,
        abort_reason: str | None = None,
    ) -> None:
        with self.transaction() as connection:
            changed = connection.execute(
                """
                UPDATE agent_runs
                SET status = ?, reader_calls = ?, proposer_calls = ?,
                    tool_calls = ?, denials = ?, last_result_json = ?,
                    abort_reason = ?, updated_at = ?
                WHERE run_id = ?
                """,
                (
                    status,
                    reader_calls,
                    proposer_calls,
                    tool_calls,
                    denials,
                    json.dumps(dict(last_result or {}), sort_keys=True),
                    abort_reason,
                    utc_iso(),
                    run_id,
                ),
            )
        if changed.rowcount != 1:
            raise KeyError(f"agent run not found: {run_id}")

    def record_tool_call(
        self,
        *,
        call_id: str,
        run_id: str,
        sequence: int,
        tool_name: str,
        input_sha256: str,
        result: Mapping[str, object],
        provenance: Mapping[str, object],
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """
                INSERT INTO tool_calls (
                    call_id, run_id, sequence, tool_name, input_sha256,
                    result_json, provenance_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call_id,
                    run_id,
                    sequence,
                    tool_name,
                    input_sha256,
                    json.dumps(dict(result), sort_keys=True),
                    json.dumps(dict(provenance), sort_keys=True),
                    utc_iso(),
                ),
            )

    def save_proposal(
        self,
        *,
        proposal_id: str,
        request_id: str,
        work_order_id: str,
        employee: str,
        project: str,
        action: str,
        role: str,
        proposal_hash: str,
        state: str = "PRECHECKED",
        model_name: str = "unknown",
        model_digest: str | None = None,
    ) -> None:
        """Persist a proposal, never an authoritative permission change."""

        with self.transaction() as connection:
            connection.execute(
                """
                INSERT INTO proposals (
                    proposal_id, request_id, work_order_id, employee, project,
                    action, role, model_name, model_digest, proposal_hash,
                    created_at, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal_id,
                    request_id,
                    work_order_id,
                    employee,
                    project,
                    action,
                    role,
                    model_name,
                    model_digest,
                    proposal_hash,
                    utc_iso(),
                    state,
                ),
            )

    def is_halted(self, *, actor: str, session_hash: str | None = None) -> bool:
        now = utc_iso()
        clauses = ["(scope = 'actor' AND subject = ?)"]
        params: list[object] = [actor]
        if session_hash:
            clauses.append("(scope = 'session' AND subject = ?)")
            params.append(session_hash)
        with self.read() as connection:
            row = connection.execute(
                f"""
                SELECT 1 FROM halt_state
                WHERE cleared_at IS NULL AND expires_at > ?
                  AND ({' OR '.join(clauses)})
                LIMIT 1
                """,
                (now, *params),
            ).fetchone()
        return row is not None
