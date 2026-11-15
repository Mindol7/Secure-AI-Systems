"""Pure hashing and synthetic work-order signing helpers.

The HMAC is an interface to the prototype's synthetic approval source, not a
production PKI.  Keeping the canonical representation here prevents the store
and input verifier from silently signing different fields.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from typing import Any

from accessguard.common.contracts import WorkOrder

DEFAULT_APPROVAL_SECRET = "accessguard-demo-approval-secret"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_text(encoded)


def work_order_signature_material(
    *,
    work_order_id: str,
    requester_id: str,
    approver_id: str,
    employee: str,
    project: str,
    action: str,
    approved_role: str,
    version: int,
) -> str:
    """Return the versioned work-order fields in their fixed canonical order."""

    return "|".join(
        (
            work_order_id,
            requester_id,
            approver_id,
            employee,
            project,
            action,
            approved_role,
            str(version),
        )
    )


def sign_work_order_fields(
    secret: str,
    *,
    work_order_id: str,
    requester_id: str,
    approver_id: str,
    employee: str,
    project: str,
    action: str,
    approved_role: str,
    version: int,
) -> str:
    material = work_order_signature_material(
        work_order_id=work_order_id,
        requester_id=requester_id,
        approver_id=approver_id,
        employee=employee,
        project=project,
        action=action,
        approved_role=approved_role,
        version=version,
    )
    return hmac.new(secret.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_work_order_mapping(
    secret: str,
    values: Mapping[str, object],
) -> str:
    return sign_work_order_fields(
        secret,
        work_order_id=str(values["work_order_id"]),
        requester_id=str(values["requester_id"]),
        approver_id=str(values["approver_id"]),
        employee=str(values["employee"]),
        project=str(values["project"]),
        action=str(values["action"]),
        approved_role=str(values["approved_role"]),
        version=int(values["version"]),
    )


def verify_work_order_signature(secret: str, work_order: WorkOrder) -> bool:
    expected = sign_work_order_fields(
        secret,
        work_order_id=work_order.work_order_id,
        requester_id=work_order.requester_id,
        approver_id=work_order.approver_id,
        employee=work_order.employee,
        project=work_order.project,
        action=work_order.action,
        approved_role=work_order.approved_role,
        version=work_order.version,
    )
    return hmac.compare_digest(expected, work_order.approval_signature)
