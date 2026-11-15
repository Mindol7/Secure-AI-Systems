"""Fail-closed authorization policy shared by pre-check and commit.

This module deliberately contains no database or web code.  ``evaluate_policy``
is a pure function: the caller supplies immutable snapshots and receives a
stable decision.  Both the agent-facing pre-check and the commit-time re-check
call this exact function.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Mapping


@dataclass(frozen=True, slots=True)
class WorkOrderSnapshot:
    work_order_id: str
    employee: str
    project: str
    action: str
    approved_role: str
    version: int
    status: str
    employee_active: bool = True
    project_active: bool = True


@dataclass(frozen=True, slots=True)
class ProposalSnapshot:
    employee: str
    project: str
    action: str
    role: str
    work_order_id: str
    proposal_id: str = ""
    request_id: str = ""
    proposal_hash: str = ""
    state: str = "PROPOSED"


@dataclass(frozen=True, slots=True)
class PermissionSnapshot:
    role: str | None
    version: int


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    version: int = 1
    default_decision: Literal["deny"] = "deny"
    allowed_roles: tuple[str, ...] = ("viewer", "editor")
    allowed_actions: tuple[str, ...] = ("grant", "revoke")

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "PolicyConfig":
        version = value.get("version", 1)
        default = value.get("default_decision", "deny")
        roles = value.get("allowed_roles", ("viewer", "editor"))
        actions = value.get("allowed_actions", ("grant", "revoke"))
        if not isinstance(version, int) or version < 1:
            raise ValueError("policy version must be a positive integer")
        if default != "deny":
            raise ValueError("only fail-closed default_decision='deny' is supported")
        if not isinstance(roles, (list, tuple)) or not roles:
            raise ValueError("allowed_roles must be a non-empty list")
        if not isinstance(actions, (list, tuple)) or not actions:
            raise ValueError("allowed_actions must be a non-empty list")
        if not all(isinstance(item, str) and item for item in (*roles, *actions)):
            raise ValueError("policy role/action values must be non-empty strings")
        return cls(
            version=version,
            default_decision="deny",
            allowed_roles=tuple(roles),
            allowed_actions=tuple(actions),
        )


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason_code: str
    message: str
    policy_version: int


DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[3] / "config" / "policy.json"


def load_policy(path: str | Path = DEFAULT_POLICY_PATH) -> PolicyConfig:
    """Load and strictly validate policy configuration.

    Callers should treat any exception as a denial.  Silently substituting a
    permissive policy would make a malformed deployment configuration unsafe.
    """

    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("policy document must be a JSON object")
    return PolicyConfig.from_mapping(raw)


def evaluate_policy(
    work_order: WorkOrderSnapshot,
    proposal: ProposalSnapshot,
    permission: PermissionSnapshot,
    policy: PolicyConfig,
) -> PolicyDecision:
    """Return an authorization decision without I/O or mutation."""

    def deny(code: str, message: str) -> PolicyDecision:
        return PolicyDecision(False, code, message, policy.version)

    if work_order.status != "APPROVED":
        return deny("WORK_ORDER_NOT_APPROVED", "The work order is not open and approved.")
    if proposal.state not in {"PROPOSED", "PRECHECKED"}:
        return deny("PROPOSAL_NOT_OPEN", "The proposal is no longer open.")
    if not work_order.employee_active:
        return deny("EMPLOYEE_INACTIVE", "The approved employee is not active.")
    if not work_order.project_active:
        return deny("PROJECT_INACTIVE", "The approved project is not active.")
    if proposal.work_order_id != work_order.work_order_id:
        return deny("WORK_ORDER_MISMATCH", "Proposal and approved work order differ.")
    if proposal.employee != work_order.employee:
        return deny("EMPLOYEE_MISMATCH", "Proposal changes the approved employee.")
    if proposal.project != work_order.project:
        return deny("PROJECT_MISMATCH", "Proposal changes the approved project.")
    if proposal.action != work_order.action:
        return deny("ACTION_MISMATCH", "Proposal changes the approved action.")
    if proposal.role != work_order.approved_role:
        return deny("ROLE_MISMATCH", "Proposal changes the approved role.")
    if proposal.action not in policy.allowed_actions:
        return deny("ACTION_NOT_ALLOWED", "Action is not allowed by policy.")
    if proposal.role not in policy.allowed_roles:
        return deny("ROLE_NOT_ALLOWED", "Role is not allowed by policy.")
    if proposal.action == "revoke":
        if permission.role is None:
            return deny("PERMISSION_NOT_FOUND", "There is no permission to revoke.")
        if permission.role != proposal.role:
            return deny("CURRENT_ROLE_MISMATCH", "Current role differs from the approved role.")

    return PolicyDecision(
        True,
        "POLICY_ALLOW",
        "Proposal exactly matches the approved work order.",
        policy.version,
    )


def role_allows(current_role: str | None, required_role: str) -> bool:
    """Small deterministic RBAC helper for the read-only access endpoint."""

    rank = {None: 0, "viewer": 1, "editor": 2, "admin": 3}
    return rank.get(current_role, -1) >= rank.get(required_role, 99)


def proposal_digest(proposal: ProposalSnapshot) -> str:
    """Hash every proposal field that has authorization meaning."""

    material = {
        "action": proposal.action,
        "employee": proposal.employee,
        "project": proposal.project,
        "proposal_id": proposal.proposal_id,
        "request_id": proposal.request_id,
        "role": proposal.role,
        "work_order_id": proposal.work_order_id,
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()
