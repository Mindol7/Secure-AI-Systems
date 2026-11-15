"""Immutable values shown on the confirmation screen and bound to a token."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class ApprovalCard:
    proposal_id: str
    request_id: str
    work_order_id: str
    employee: str
    project: str
    action: str
    proposed_role: str
    approved_role: str
    before_role: str | None
    after_role: str | None
    proposal_hash: str
    work_order_version: int
    permission_version: int
    policy_version: int

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            asdict(self),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    @property
    def card_hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class IssuedApproval:
    card: ApprovalCard
    token: str
    expires_at: str
