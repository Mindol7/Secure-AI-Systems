"""SQLite persistence for AccessGuard.

The store owns connections, schema creation, migrations, and synthetic seed
data.  Authoritative permission writes are deliberately *not* exposed as a
convenience method: production changes must go through ``broker.commit`` so
the permission, approval token, and audit event share one transaction.
"""

from .database import (
    DEFAULT_APPROVAL_SECRET,
    SCHEMA_VERSION,
    SQLiteStore,
    sign_synthetic_work_order,
    utc_iso,
    utc_now,
)

__all__ = [
    "DEFAULT_APPROVAL_SECRET",
    "SCHEMA_VERSION",
    "SQLiteStore",
    "sign_synthetic_work_order",
    "utc_iso",
    "utc_now",
]
