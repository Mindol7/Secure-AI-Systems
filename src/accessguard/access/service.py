from __future__ import annotations

from dataclasses import asdict, dataclass

from accessguard.store import SQLiteStore

ROLE_RANK = {"viewer": 1, "editor": 2, "admin": 3}


@dataclass(frozen=True)
class AccessDecision:
    employee: str
    project: str
    required_role: str
    current_role: str | None
    permission_version: int
    allowed: bool
    status_code: int

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class AccessService:
    """Return HTTP-domain 200/403 decisions from the current database role."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def check(
        self,
        *,
        employee: str,
        project: str,
        required_role: str = "viewer",
    ) -> AccessDecision:
        if required_role not in ROLE_RANK:
            raise ValueError(f"unknown required role: {required_role}")
        permission = self.store.get_permission(employee, project)
        current_role, version = permission if permission else (None, 0)
        allowed = (
            current_role in ROLE_RANK
            and ROLE_RANK[str(current_role)] >= ROLE_RANK[required_role]
        )
        return AccessDecision(
            employee=employee,
            project=project,
            required_role=required_role,
            current_role=current_role,
            permission_version=version,
            allowed=allowed,
            status_code=200 if allowed else 403,
        )
