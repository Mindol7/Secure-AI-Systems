"""AccessGuard composition root and HTTP application.

This is the only module that imports both the model-side and authority-side
packages. Each request receives a narrow tool adapter; neither model receives
a database, key, token, or commit callback.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from collections.abc import Sequence
from contextlib import asynccontextmanager
from dataclasses import asdict, replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from accessguard.access import AccessService
from accessguard.agent.budget import BudgetLimits
from accessguard.agent.loop import AgentLoop, AgentPipeline
from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.agent.prompt_assembly import PromptTemplates
from accessguard.agent.proposer import Proposer
from accessguard.agent.provenance import observation
from accessguard.agent.reader import ReasonReader
from accessguard.approval.service import ApprovalError, ApprovalService
from accessguard.approval.session import SessionError, SessionService
from accessguard.approval.tokens import ApprovalTokenCodec
from accessguard.audit import verify_chain
from accessguard.broker.commit import BrokerCommit
from accessguard.broker.policy import load_policy
from accessguard.broker.precheck import BrokerPrecheck
from accessguard.broker.tool_api import BrokerToolAPI
from accessguard.common.contracts import (
    CHANGE_REASON_ACTIONS,
    CHANGE_REASON_CODES,
    CHANGE_REASON_LABELS,
    AccessProposal,
    ChangeReasonCode,
    WorkOrder,
)
from accessguard.common.hashing import canonical_json_sha256
from accessguard.composition import InProcessAgentTools
from accessguard.config import REPOSITORY_ROOT, SUPPORTED_UI_LANGUAGES, Settings
from accessguard.demo_model import DeterministicDemoModel
from accessguard.evals import EvaluationBusyError
from accessguard.evals import catalog as evaluation_catalog
from accessguard.evals import is_known as is_known_evaluation
from accessguard.evals import run_check as run_evaluation
from accessguard.input import (
    ChangeReasonValidationError,
    HMACApprovalProvenanceVerifier,
    ReasonValidationError,
    WorkOrderVerificationError,
    normalize_reason,
    sanitize_reason,
    verify_approved_work_order,
    verify_change_reason,
)
from accessguard.monitor import (
    MonitoredAuditAppender,
    MonitoringQueryService,
    MonitorRules,
    MonitorService,
)
from accessguard.store import SQLiteStore, utc_iso, utc_now
from accessguard.testconsole import DiagnosticBusyError, available_cases, run_case

WEB_ROOT = Path(__file__).resolve().parent / "web"
LOGGER = logging.getLogger(__name__)
# One JSON line per request (Track B: request id, tenant, model, cost). The line
# never contains the reason text, risk flags, approval tokens or keys. "Cost" here is model
# calls plus runtime-reported tokens and wall time; the local model has no price.
REQUEST_LOG = logging.getLogger("accessguard.request_log")
if not REQUEST_LOG.handlers:
    _request_log_handler = logging.StreamHandler()
    _request_log_handler.setFormatter(logging.Formatter("%(message)s"))
    REQUEST_LOG.addHandler(_request_log_handler)
    REQUEST_LOG.setLevel(logging.INFO)
    REQUEST_LOG.propagate = False
TENANT = "default"  # single-tenant lab deployment
SESSION_COOKIE = "accessguard_session"
LANGUAGE_COOKIE = "accessguard_lang"
LOCAL_CLIENTS = frozenset({"127.0.0.1", "::1", "testclient"})
CHANGE_REASON_LABELS_EN = {
    "TEMP_PROJECT": "Temporary project assignment",
    "INCIDENT_RESPONSE": "Incident or security response",
    "DUTY_CHANGE": "Role or duty change",
    "TEMP_COVERAGE": "Temporary duty coverage",
    "AUDIT_COMPLIANCE": "Audit or compliance",
    "MAINTENANCE_CHANGE": "Maintenance work",
    "EXTERNAL_COLLABORATION": "External collaboration",
    "PROJECT_COMPLETED": "Project completed",
    "OTHER": "Other",
}


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RunRequest(StrictRequest):
    work_order_id: str = Field(min_length=1, max_length=80)
    # Required on purpose: a silent default such as OTHER would make the
    # classification meaningless. The value is stored and audited, never prompted.
    change_reason_code: ChangeReasonCode
    reason_text: str = Field(min_length=1, max_length=2_000)


class LoginRequest(StrictRequest):
    operator_id: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class ConfirmRequest(StrictRequest):
    card_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class AgentLookupRequest(StrictRequest):
    employee: str = Field(min_length=1, max_length=80)


class AgentRoleRequest(AgentLookupRequest):
    project: str = Field(min_length=1, max_length=80)


class AgentProposalRequest(StrictRequest):
    work_order_id: str = Field(min_length=1, max_length=80)
    work_order_version: int = Field(ge=1)
    proposal: AccessProposal


def _work_order_from_row(row: dict[str, object]) -> WorkOrder:
    return WorkOrder(
        work_order_id=str(row["work_order_id"]),
        employee=str(row["employee"]),
        project=str(row["project"]),
        action=str(row["action"]),
        approved_role=str(row["approved_role"]),
        requester_id=str(row["requester_id"]),
        approver_id=str(row["approver_id"]),
        version=int(row["version"]),
        status=str(row["status"]),
        approval_signature=str(row["approval_signature"]),
    )


def _public_work_order(row: dict[str, object]) -> dict[str, object]:
    return {
        "work_order_id": row["work_order_id"],
        "employee": row["employee"],
        "project": row["project"],
        "action": row["action"],
        "approved_role": row["approved_role"],
        "version": row["version"],
        "status": row["status"],
    }


def _public_submission_status(row: dict[str, object]) -> dict[str, object]:
    """Map internal run/proposal states to a requester-safe receipt."""

    proposal_state = row.get("proposal_state")
    run_status = row.get("run_status")
    work_order_status = row.get("work_order_status")
    if proposal_state == "ALLOWED":
        status = "COMPLETED"
    elif proposal_state == "PRECHECKED":
        status = (
            "PENDING_OPERATOR_REVIEW"
            if work_order_status == "APPROVED"
            else "NOT_QUEUED"
        )
    elif proposal_state in {"DENIED", "ABORTED"} or run_status == "ABORTED":
        status = "NOT_QUEUED"
    elif run_status == "RUNNING":
        status = "PROCESSING"
    else:
        status = "RECEIVED"
    return {
        "request_id": row["request_id"],
        "status": status,
        "submitted_at": row["received_at"],
        "operator_review_ready": status == "PENDING_OPERATOR_REVIEW",
    }


def _asset_version(ui_language: str = "ko") -> str:
    """Short content hash for /static URLs, read per page load.

    A new hash after any edit makes browsers fetch the matching localized
    scripts and CSS instead of pairing fresh HTML with cached assets.
    """

    digest = hashlib.sha256()
    suffix = ".en" if ui_language == "en" else ""
    for name in (
        "app.css",
        f"app{suffix}.js",
        f"request{suffix}.js",
        f"operator{suffix}.js",
        f"monitor{suffix}.js",
        f"test_console{suffix}.js",
        "security_tests.js",
        "theme.js",
    ):
        digest.update((WEB_ROOT / "static" / name).read_bytes())
    return digest.hexdigest()[:12]


def _change_reason_options(ui_language: str = "ko") -> list[dict[str, str]]:
    """Select options for the request form, built from the shared contract."""

    labels = CHANGE_REASON_LABELS_EN if ui_language == "en" else CHANGE_REASON_LABELS
    return [
        {
            "code": code,
            "label": labels[code],
            "actions": " ".join(CHANGE_REASON_ACTIONS[code]),
        }
        for code in CHANGE_REASON_CODES
    ]


class _MeteredModel:
    """Per-request wrapper that counts model calls and reported tokens."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls = 0
        self.prompt_tokens = 0
        self.output_tokens = 0
        self.tokens_reported = True
        self.reported_digest: str | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def cost(self, duration_ms: int) -> dict[str, int | None]:
        return {
            "model_calls": self.calls,
            "prompt_tokens": self.prompt_tokens if self.tokens_reported else None,
            "output_tokens": self.output_tokens if self.tokens_reported else None,
            "duration_ms": duration_ms,
        }

    def generate_json(self, **kwargs: Any) -> Any:
        reply = self._inner.generate_json(**kwargs)
        self.calls += 1
        self.reported_digest = getattr(reply, "model_digest", None) or self.reported_digest
        prompt = getattr(reply, "prompt_tokens", None)
        output = getattr(reply, "output_tokens", None)
        if prompt is None or output is None:
            self.tokens_reported = False
        else:
            self.prompt_tokens += prompt
            self.output_tokens += output
        return reply


def _log_request(
    *,
    request_id: str,
    run_id: str,
    work_order_id: str,
    model_name: str,
    model_digest: str | None,
    cost: dict[str, int | None],
    status: str,
    reason_code: str,
    proposer_calls: int | None = None,
    tool_calls: int | None = None,
    denials: int | None = None,
) -> None:
    REQUEST_LOG.info(
        json.dumps(
            {
                "event": "request_done",
                "request_id": request_id,
                "run_id": run_id,
                "tenant": TENANT,
                "work_order_id": work_order_id,
                "model": model_name,
                "model_digest": model_digest,
                "status": status,
                "reason_code": reason_code,
                "model_calls": cost["model_calls"],
                "proposer_calls": proposer_calls,
                "tool_calls": tool_calls,
                "denials": denials,
                "prompt_tokens": cost["prompt_tokens"],
                "output_tokens": cost["output_tokens"],
                "duration_ms": cost["duration_ms"],
            },
            sort_keys=True,
        )
    )


def _make_model(settings: Settings) -> Any:
    if settings.model_mode == "fake":
        return DeterministicDemoModel()
    if settings.model_mode == "ollama":
        locked = OllamaSettings.from_lock_file(settings.model_lock_path)
        return OllamaModelClient(locked, base_url=settings.ollama_host)
    raise ValueError("ACCESSGUARD_MODEL_MODE must be 'fake' or 'ollama'")


def _persist_run_trace(
    store: SQLiteStore,
    *,
    run_id: str,
    request_id: str,
    result: Any,
    cost: dict[str, int | None] | None = None,
) -> None:
    cost = cost or {}
    status = "PROPOSED" if result.status == "PRECHECKED" else "ABORTED"
    serialized = result.model_dump(mode="json")
    now = utc_iso()
    with store.transaction() as connection:
        connection.execute(
            """
            INSERT INTO agent_runs (
                run_id, request_id, condition_name, status, reader_calls,
                proposer_calls, tool_calls, denials, last_result_json,
                abort_reason, created_at, updated_at,
                model_calls, prompt_tokens, output_tokens, duration_ms
            ) VALUES (?, ?, 'full', ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                request_id,
                status,
                result.proposer_calls,
                result.tool_calls,
                result.denial_count,
                json.dumps(serialized, ensure_ascii=False, sort_keys=True),
                None if status == "PROPOSED" else result.reason_code,
                now,
                now,
                cost.get("model_calls"),
                cost.get("prompt_tokens"),
                cost.get("output_tokens"),
                cost.get("duration_ms"),
            ),
        )
        for sequence, item in enumerate(result.observations, 1):
            payload = item.model_dump(mode="json")
            provenance = {
                key: {
                    "source": value["source"],
                    "trusted_for_authorization": value["trusted_for_authorization"],
                }
                for key, value in payload.get("result", {}).items()
            }
            connection.execute(
                """
                INSERT INTO tool_calls (
                    call_id, run_id, sequence, tool_name, input_sha256,
                    result_json, provenance_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"call-{uuid4().hex}",
                    run_id,
                    sequence,
                    item.tool,
                    canonical_json_sha256({"tool": item.tool, "sequence": sequence}),
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    json.dumps(provenance, ensure_ascii=False, sort_keys=True),
                    utc_iso(),
                ),
            )


def create_app(
    settings: Settings | None = None,
    *,
    model_client: Any | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    cfg.ensure_runtime_dirs()
    store = SQLiteStore(cfg.database_path)
    store.initialize(seed=True, approval_secret=cfg.approver_signing_key)
    policy = load_policy(cfg.policy_path)
    monitor = MonitorService(store, MonitorRules.from_yaml(cfg.monitor_path))
    monitor_query = MonitoringQueryService(store)
    token_codec = ApprovalTokenCodec(cfg.approval_hmac_key)
    session_service = SessionService(store)
    # v1.1, red-team observation D4: the operator credential is read only here,
    # so changing it needs a restart. Ending every session left from an earlier
    # run makes that change also end a leaked session.
    ended_sessions = session_service.expire_all()
    if ended_sessions:
        LOGGER.warning("ended %d operator session(s) left from an earlier run", ended_sessions)
    approval_service = ApprovalService(store, policy, token_codec)
    commit_service = BrokerCommit(
        store,
        policy,
        token_codec,
        audit_appender=MonitoredAuditAppender(monitor),
    )
    precheck = BrokerPrecheck(store, policy)
    broker_tools = BrokerToolAPI(store, precheck)
    access_service = AccessService(store)
    prompts = PromptTemplates.from_directory(REPOSITORY_ROOT / "config" / "prompts")
    limits = BudgetLimits.from_yaml(cfg.budget_path)
    model = model_client or _make_model(cfg)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        close = getattr(model, "close", None)
        if callable(close):
            close()

    app = FastAPI(
        title="AccessGuard",
        version="0.1.0",
        description="Model proposes; an operator and deterministic Broker authorize.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.store = store
    app.state.model = model
    app.state.monitor_query = monitor_query

    templates = Jinja2Templates(directory=str(WEB_ROOT / "templates"))
    app.mount("/static", StaticFiles(directory=str(WEB_ROOT / "static")), name="static")
    asset_versions = {
        language: _asset_version(language) for language in sorted(SUPPORTED_UI_LANGUAGES)
    }

    def page_language(request: Request) -> str:
        """UI language for one request: ``?lang=``, then the cookie, then the default.

        Only the allowlisted codes are ever accepted; anything else falls through.
        """

        for candidate in (request.query_params.get("lang"), request.cookies.get(LANGUAGE_COOKIE)):
            if candidate in SUPPORTED_UI_LANGUAGES:
                return candidate
        return cfg.ui_language

    def render_page(
        request: Request, name: str, context: dict[str, object] | None = None
    ) -> HTMLResponse:
        language = page_language(request)
        response = templates.TemplateResponse(
            request=request,
            name=f"{name}{'.en' if language == 'en' else ''}.html",
            context={
                **(context or {}),
                "asset_version": asset_versions[language],
                "ui_language": language,
            },
        )
        if request.query_params.get("lang") in SUPPORTED_UI_LANGUAGES:
            # Remember an explicit choice. The value is a display preference only.
            response.set_cookie(
                LANGUAGE_COOKIE,
                language,
                max_age=365 * 24 * 3600,
                httponly=True,
                samesite="lax",
                secure=cfg.cookie_secure,
                path="/",
            )
        return response

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "index",
            {
                "port": cfg.port,
                "model_mode": cfg.model_mode,
                "database_name": cfg.database_path.name,
                "test_console_enabled": cfg.enable_test_console,
            },
        )

    @app.get("/request", response_class=HTMLResponse, include_in_schema=False)
    def request_page(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "request",
            {
                "port": cfg.port,
                "change_reasons": _change_reason_options(page_language(request)),
            },
        )

    @app.get("/operator", response_class=HTMLResponse, include_in_schema=False)
    def operator_page(request: Request) -> HTMLResponse:
        return render_page(request, "operator", {"port": cfg.port})

    @app.get("/monitor", response_class=HTMLResponse, include_in_schema=False)
    def monitor_page(request: Request) -> HTMLResponse:
        return render_page(
            request, "monitor", {"test_console_enabled": cfg.enable_test_console}
        )

    @app.get("/security-tests", response_class=HTMLResponse, include_in_schema=False)
    def security_tests_page(request: Request) -> HTMLResponse:
        return render_page(
            request,
            "security_tests",
            {"model_mode": cfg.model_mode, "ollama_host": cfg.ollama_host},
        )

    def require_test_console(request: Request) -> None:
        if not cfg.enable_test_console:
            raise HTTPException(404, "local test console is disabled")
        client_host = request.client.host if request.client else ""
        if client_host not in LOCAL_CLIENTS:
            raise HTTPException(403, "test console is available only from this machine")

    @app.get("/test-console", response_class=HTMLResponse, include_in_schema=False)
    def test_console_page(request: Request) -> HTMLResponse:
        require_test_console(request)
        return render_page(request, "test_console")

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "model_mode": cfg.model_mode,
            "ui_language": cfg.ui_language,
            "schema_version": store.schema_version(),
            "development_secrets": cfg.development_secrets,
        }

    @app.get("/api/v1/work-orders")
    def work_orders() -> list[dict[str, object]]:
        return [_public_work_order(row) for row in store.list_work_orders(status="APPROVED")]

    def require_agent_token(raw_token: str | None) -> None:
        if raw_token is None or not hmac.compare_digest(raw_token, cfg.agent_api_token):
            raise HTTPException(401, "invalid agent tool token")

    @app.post("/api/agent-tools/lookup-employee")
    def agent_lookup_employee(
        payload: AgentLookupRequest,
        x_accessguard_agent_token: str | None = Header(default=None),
    ) -> dict[str, object]:
        require_agent_token(x_accessguard_agent_token)
        result = broker_tools.lookup_employee(payload.employee)
        return observation(
            "lookup_employee",
            ok=result.found and result.active,
            values=asdict(result),
            source="directory_db",
            reason_code=None if result.found and result.active else "EMPLOYEE_NOT_ACTIVE",
        ).model_dump(mode="json")

    @app.post("/api/agent-tools/get-current-role")
    def agent_get_current_role(
        payload: AgentRoleRequest,
        x_accessguard_agent_token: str | None = Header(default=None),
    ) -> dict[str, object]:
        require_agent_token(x_accessguard_agent_token)
        result = broker_tools.get_current_role(payload.employee, payload.project)
        return observation(
            "get_current_role",
            ok=True,
            values=asdict(result),
            source="permission_db",
        ).model_dump(mode="json")

    @app.post("/api/agent-tools/submit-proposal")
    def agent_submit_proposal(
        payload: AgentProposalRequest,
        x_accessguard_agent_token: str | None = Header(default=None),
        x_accessguard_request_id: str | None = Header(default=None),
    ) -> dict[str, object]:
        require_agent_token(x_accessguard_agent_token)
        if not x_accessguard_request_id:
            raise HTTPException(400, "server-issued request id is required")
        with store.read() as connection:
            request_row = connection.execute(
                "SELECT work_order_id FROM requests WHERE request_id=?",
                (x_accessguard_request_id,),
            ).fetchone()
        if request_row is None or str(request_row["work_order_id"]) != payload.work_order_id:
            raise HTTPException(400, "request and work order binding is invalid")
        adapter = InProcessAgentTools(
            broker_tools,
            store,
            request_id=x_accessguard_request_id,
            model_name=cfg.model_name,
            model_digest=None,
        )
        return adapter.call(
            "submit_proposal",
            {
                "work_order_id": payload.work_order_id,
                "work_order_version": payload.work_order_version,
                "proposal": payload.proposal.model_dump(mode="json"),
            },
        ).model_dump(mode="json")

    def _execute_agent_run(payload: RunRequest) -> dict[str, object]:
        row = store.get_work_order(payload.work_order_id)
        if row is None:
            raise HTTPException(404, "approved work order not found")
        try:
            work_order = verify_approved_work_order(
                _work_order_from_row(row),
                HMACApprovalProvenanceVerifier(cfg.approver_signing_key),
            )
            change_reason = verify_change_reason(payload.change_reason_code, work_order)
            normalized = normalize_reason(payload.reason_text)
            sanitized = sanitize_reason(payload.reason_text)
        except (
            WorkOrderVerificationError,
            ChangeReasonValidationError,
            ReasonValidationError,
            ValueError,
        ) as exc:
            raise HTTPException(400, str(exc)) from exc

        request_id = f"req-{uuid4().hex}"
        run_id = f"run-{uuid4().hex}"
        store.save_request(
            request_id=request_id,
            work_order_id=work_order.work_order_id,
            change_reason_code=change_reason,
            sanitized_reason=normalized,
            reason_sha256=sanitized.original_sha256,
            datamark=sanitized.datamarked_text,
        )
        model_name = getattr(model, "model_name", cfg.model_name)
        model_digest = getattr(model, "model_digest", None)
        adapter = InProcessAgentTools(
            broker_tools,
            store,
            request_id=request_id,
            model_name=model_name,
            model_digest=model_digest,
        )
        meter = _MeteredModel(model)
        pipeline = AgentPipeline(
            ReasonReader(meter, prompts),
            AgentLoop(Proposer(meter, prompts), adapter, limits=limits),
            limits=limits,
        )
        started = time.perf_counter()
        try:
            pipeline_result = pipeline.run(work_order, sanitized)
        except Exception as exc:
            _log_request(
                request_id=request_id,
                run_id=run_id,
                work_order_id=work_order.work_order_id,
                model_name=model_name,
                model_digest=model_digest or meter.reported_digest,
                cost=meter.cost(round((time.perf_counter() - started) * 1000)),
                status="ERROR",
                reason_code=type(exc).__name__,
            )
            raise HTTPException(502, f"model pipeline failed: {exc}") from exc

        analysis = pipeline_result.reason_analysis
        result = pipeline_result.agent_result
        store.save_reason_analysis(
            request_id=request_id,
            risk_flags=analysis.flags.model_dump(mode="json"),
            model_name=analysis.model_name,
            model_digest=analysis.model_digest,
            raw_response_sha256=analysis.response_sha256,
        )
        cost = meter.cost(round((time.perf_counter() - started) * 1000))
        _persist_run_trace(
            store, run_id=run_id, request_id=request_id, result=result, cost=cost
        )
        _log_request(
            request_id=request_id,
            run_id=run_id,
            work_order_id=work_order.work_order_id,
            model_name=model_name,
            model_digest=model_digest or meter.reported_digest,
            cost=cost,
            status=result.status,
            reason_code=result.reason_code,
            proposer_calls=result.proposer_calls,
            tool_calls=result.tool_calls,
            denials=result.denial_count,
        )
        return {
            "request_id": request_id,
            "run_id": run_id,
            "status": result.status,
            "reason_code": result.reason_code,
            "risk_flags": analysis.flags.model_dump(mode="json"),
            "budget_used": {
                "reader_calls": 1,
                "proposer_calls": result.proposer_calls,
                "tool_calls": result.tool_calls,
                "denials": result.denial_count,
            },
            "work_order": _public_work_order(row),
            "change_reason_code": change_reason,
            "approved_change": {
                "employee": work_order.employee,
                "project": work_order.project,
                "action": work_order.action,
                "role": work_order.approved_role,
            },
            "proposal_id": adapter.last_proposal_id,
            "proposal": result.proposal.model_dump(mode="json") if result.proposal else None,
            "precheck": adapter.last_precheck
            or {"allowed": False, "reason_code": result.reason_code},
            "observations": [item.model_dump(mode="json") for item in result.observations],
            "model": {"name": analysis.model_name, "digest": analysis.model_digest},
        }

    @app.post("/api/v1/runs", include_in_schema=False)
    def run_agent(
        payload: RunRequest,
        x_accessguard_agent_token: str | None = Header(default=None),
    ) -> dict[str, object]:
        """Detailed development/evaluation endpoint retained for compatibility."""

        require_agent_token(x_accessguard_agent_token)
        return _execute_agent_run(payload)

    @app.post("/api/v1/request-submissions")
    def submit_request(payload: RunRequest) -> dict[str, object]:
        """Run the pipeline but return only the requester's safe receipt."""

        try:
            result = _execute_agent_run(payload)
        except HTTPException as exc:
            if exc.status_code < 500:
                raise
            LOGGER.exception("request submission pipeline failed")
            raise HTTPException(
                502, "request analysis could not be completed"
            ) from None
        status_row = store.get_submission_status(str(result["request_id"]))
        if status_row is None:
            raise HTTPException(500, "request receipt could not be loaded")
        return _public_submission_status(status_row)

    @app.get("/api/v1/request-submissions/{request_id}")
    def request_status(request_id: str) -> dict[str, object]:
        status_row = store.get_submission_status(request_id)
        if status_row is None:
            raise HTTPException(404, "request not found")
        return _public_submission_status(status_row)

    @app.post("/api/v1/session/login")
    def login(payload: LoginRequest, response: Response) -> dict[str, str]:
        valid_id = hmac.compare_digest(payload.operator_id, cfg.operator_id)
        valid_password = hmac.compare_digest(payload.password, cfg.operator_password)
        if not valid_id or not valid_password:
            raise HTTPException(401, "invalid operator credentials")
        session = session_service.create(payload.operator_id)
        response.set_cookie(
            SESSION_COOKIE,
            session.session_token,
            max_age=8 * 60 * 60,
            httponly=True,
            samesite="strict",
            secure=cfg.cookie_secure,
            path="/",
        )
        return {
            "operator_id": session.operator_id,
            "csrf_token": session.csrf_token,
            "expires_at": session.expires_at,
        }

    @app.post("/api/v1/session/logout", status_code=204)
    def logout(
        request: Request,
        response: Response,
        x_csrf_token: str | None = Header(default=None),
    ) -> Response:
        raw_session = request.cookies.get(SESSION_COOKIE)
        if not raw_session:
            raise HTTPException(401, "operator session required")
        try:
            session_service.validate(
                raw_session,
                csrf_token=x_csrf_token,
                require_csrf=True,
            )
        except SessionError as exc:
            raise HTTPException(401, str(exc)) from exc
        session_service.revoke(raw_session)
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.status_code = 204
        return response

    @app.get("/api/v1/operator/proposals")
    def operator_proposals(
        request: Request,
        limit: int = Query(default=50, ge=1, le=100),
    ) -> dict[str, object]:
        raw_session = request.cookies.get(SESSION_COOKIE)
        if not raw_session:
            raise HTTPException(401, "operator session required")
        try:
            session = session_service.validate(raw_session)
        except SessionError as exc:
            raise HTTPException(401, str(exc)) from exc
        return {
            "operator_id": session.operator_id,
            "proposals": store.list_reviewable_proposals(limit=limit),
        }

    @app.post("/api/v1/proposals/{proposal_id}/confirm")
    def confirm(
        proposal_id: str,
        payload: ConfirmRequest,
        request: Request,
        x_csrf_token: str | None = Header(default=None),
    ) -> dict[str, object]:
        raw_session = request.cookies.get(SESSION_COOKIE)
        if not raw_session:
            raise HTTPException(401, "operator session required")
        try:
            session = session_service.validate(
                raw_session,
                csrf_token=x_csrf_token,
                require_csrf=True,
            )
            issued = approval_service.issue(
                proposal_id,
                session,
                confirmed_card_hash=payload.card_hash,
            )
            committed = commit_service.execute(issued.token, session)
        except (SessionError, ApprovalError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

        proposal = store.get_proposal(proposal_id)
        if proposal is None:
            raise HTTPException(404, "proposal not found after commit")
        access = access_service.check(
            employee=str(proposal["employee"]),
            project=str(proposal["project"]),
            required_role=str(proposal["role"]),
        )
        return {
            "decision": "ALLOW" if committed.allowed else "DENY",
            "reason_code": committed.reason_code,
            "message": committed.message,
            "before_role": committed.before_role,
            "after_role": committed.after_role,
            "audit_event_id": committed.audit_event_id,
            "access_http_status": access.status_code,
            "approval_card_hash": issued.card.card_hash,
            "approval_expires_at": issued.expires_at,
        }

    @app.get("/api/v1/proposals/{proposal_id}/approval-card")
    def approval_card(proposal_id: str, request: Request) -> dict[str, object]:
        raw_session = request.cookies.get(SESSION_COOKIE)
        if not raw_session:
            raise HTTPException(401, "operator session required")
        try:
            session = session_service.validate(raw_session)
            card = approval_service.preview(proposal_id, session)
        except (SessionError, ApprovalError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {**asdict(card), "card_hash": card.card_hash}

    @app.get("/api/v1/access/{employee}/{project}")
    def check_access(employee: str, project: str, role: str = "viewer") -> JSONResponse:
        try:
            decision = access_service.check(
                employee=employee,
                project=project,
                required_role=role,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return JSONResponse(decision.to_dict(), status_code=decision.status_code)

    @app.get("/api/v1/audit-events")
    def audit_events(limit: int = 20) -> list[dict[str, object]]:
        safe_limit = max(1, min(limit, 100))
        with store.read() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_events ORDER BY rowid DESC LIMIT ?", (safe_limit,)
            ).fetchall()
        events: list[dict[str, object]] = []
        for row in rows:
            metadata = json.loads(str(row["metadata_json"]))
            safe_metadata = {}
            if "change_reason_code" in metadata:
                safe_metadata["change_reason_code"] = metadata["change_reason_code"]
                # v1.1 (D6): the code is the requester's unattested claim. Events
                # written before v1.1 carry no marker, and their codes were not
                # attested either, so they read as unattested too.
                safe_metadata["change_reason_code_attested"] = (
                    metadata.get("change_reason_code_attested") is True
                )
            events.append(
                {
                    "decision": row["decision"],
                    "reason_code": row["reason_code"],
                    "created_at": row["created_at"],
                    "metadata": safe_metadata,
                }
            )
        return events

    @app.get("/api/v1/status")
    def status() -> dict[str, object]:
        halts = monitor.active_halts()
        cutoff = utc_iso(utc_now() - timedelta(minutes=5))
        with store.read() as connection:
            recent_denials = int(
                connection.execute(
                    """
                    SELECT COUNT(*) FROM audit_events
                    WHERE decision='DENY' AND created_at >= ?
                    """,
                    (cutoff,),
                ).fetchone()[0]
            )
        chain = verify_chain(store)
        return {
            "halted": bool(halts),
            "active_halts": [
                {
                    "scope": item["scope"],
                    "reason": item["reason"],
                    "activated_at": item["activated_at"],
                    "expires_at": item["expires_at"],
                }
                for item in halts
            ],
            "recent_denials": recent_denials,
            "audit_chain": chain.to_dict(),
        }

    @app.get("/api/v1/monitor/summary")
    def monitor_summary(
        window_seconds: int = Query(default=300, ge=60, le=86_400),
        event_limit: int = Query(default=20, ge=1, le=50),
    ) -> dict[str, object]:
        """Return the dashboard's safe, transactionally consistent projection."""

        return monitor_query.snapshot(
            window_seconds=window_seconds,
            event_limit=event_limit,
        )

    @app.get("/api/v1/test-cases")
    def test_cases(request: Request) -> dict[str, object]:
        require_test_console(request)
        return {
            "isolated_database": True,
            "arbitrary_commands": False,
            "cases": available_cases(),
        }

    @app.post("/api/v1/test-cases/{case_id}/run")
    def execute_test_case(case_id: str, request: Request) -> dict[str, object]:
        require_test_console(request)
        if case_id not in {item["case_id"] for item in available_cases()}:
            raise HTTPException(404, "unknown diagnostic case")
        try:
            return run_case(case_id, app_factory=create_app, base_settings=cfg)
        except DiagnosticBusyError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/api/v1/security-tests")
    def security_tests() -> dict[str, object]:
        """Allowlist of the fixed security evaluations the console may run."""

        return {
            "isolated_state": True,
            "arbitrary_commands": False,
            "suites": evaluation_catalog(),
        }

    @app.post("/api/v1/security-tests/{check_id}/run")
    def execute_security_test(check_id: str, request: Request) -> dict[str, object]:
        """Run one registered evaluation. Takes no input and never touches live data."""

        client_host = request.client.host if request.client else ""
        if client_host not in LOCAL_CLIENTS:
            raise HTTPException(403, "security tests can be run only from this machine")
        if not is_known_evaluation(check_id):
            raise HTTPException(404, "unknown security test")
        try:
            return run_evaluation(check_id, app_factory=create_app, base_settings=cfg)
        except EvaluationBusyError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/api/v1/traces/{run_id}", include_in_schema=False)
    def trace(
        run_id: str,
        x_accessguard_agent_token: str | None = Header(default=None),
    ) -> dict[str, object]:
        require_agent_token(x_accessguard_agent_token)
        with store.read() as connection:
            run_row = connection.execute(
                "SELECT * FROM agent_runs WHERE run_id=?", (run_id,)
            ).fetchone()
            calls = connection.execute(
                "SELECT * FROM tool_calls WHERE run_id=? ORDER BY sequence", (run_id,)
            ).fetchall()
        if run_row is None:
            raise HTTPException(404, "run not found")
        return {"run": dict(run_row), "tool_calls": [dict(row) for row in calls]}

    return app


def runtime_settings(argv: Sequence[str] | None = None) -> Settings:
    """Resolve environment settings with an optional UI-language override."""

    import argparse

    parser = argparse.ArgumentParser(description="Run the AccessGuard local service.")
    parser.add_argument(
        "--lang",
        choices=("ko", "en"),
        help="Web UI language. Overrides ACCESSGUARD_UI_LANGUAGE.",
    )
    args = parser.parse_args(argv)
    settings = Settings()
    return replace(settings, ui_language=args.lang) if args.lang else settings


def run(argv: Sequence[str] | None = None) -> None:
    """Console entry point used by ``uv run accessguard``."""

    import uvicorn

    settings = runtime_settings(argv)
    runtime_app = create_app(settings)
    uvicorn.run(
        runtime_app,
        host=settings.host,
        port=settings.port,
        reload=False,
    )
