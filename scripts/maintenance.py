"""Initialize, inspect, back up, reset, and verify the local prototype data."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from accessguard.audit import verify_chain  # noqa: E402
from accessguard.config import Settings  # noqa: E402
from accessguard.monitor import MonitorService  # noqa: E402
from accessguard.store import SCHEMA_VERSION, SQLiteStore  # noqa: E402

DATA_ROOT = (ROOT / "data").resolve()
DEFAULT_DB = DATA_ROOT / "accessguard.db"


def ensure_managed_path(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    try:
        resolved.relative_to(DATA_ROOT)
    except ValueError as exc:
        raise ValueError(f"destructive reset is limited to {DATA_ROOT}") from exc
    if resolved == DATA_ROOT:
        raise ValueError("database path must be a file below the data directory")
    return resolved


def backup_database(store: SQLiteStore, output: Path, *, force: bool) -> None:
    if not store.path.exists():
        raise FileNotFoundError(f"database does not exist: {store.path}")
    output = output.expanduser().resolve()
    if output.exists() and not force:
        raise FileExistsError(f"backup already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    source = store.connect()
    target = sqlite3.connect(output)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    output.chmod(0o600)


def reset_database(
    store: SQLiteStore,
    *,
    yes: bool,
    seed: bool,
    approval_secret: str,
) -> None:
    path = ensure_managed_path(store.path)
    if not yes:
        raise RuntimeError("reset requires --yes")
    for candidate in (
        path,
        path.with_name(path.name + "-wal"),
        path.with_name(path.name + "-shm"),
    ):
        if candidate.exists():
            candidate.unlink()
    store.initialize(seed=seed, approval_secret=approval_secret)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    subparsers = parser.add_subparsers(dest="command", required=True)
    init = subparsers.add_parser("init")
    init.add_argument("--no-seed", action="store_true")
    subparsers.add_parser("status")
    subparsers.add_parser("verify-audit")
    backup = subparsers.add_parser("backup")
    backup.add_argument("--output", type=Path)
    backup.add_argument("--force", action="store_true")
    reset = subparsers.add_parser("reset")
    reset.add_argument("--yes", action="store_true")
    reset.add_argument("--no-seed", action="store_true")
    clear = subparsers.add_parser("clear-halt")
    clear.add_argument("--scope", choices=("actor", "session"), required=True)
    clear.add_argument("--subject", required=True)
    clear.add_argument("--by", required=True, dest="cleared_by")
    clear.add_argument("--reason", required=True)
    args = parser.parse_args()
    store = SQLiteStore(args.db)
    approval_secret = Settings().approver_signing_key

    if args.command == "init":
        store.initialize(
            seed=not args.no_seed,
            approval_secret=approval_secret,
        )
        print(json.dumps({"database": str(store.path), "initialized": True}, indent=2))
    elif args.command == "status":
        if not store.path.exists():
            print(json.dumps({"database": str(store.path), "exists": False}, indent=2))
            return 1
        report = {
            "database": str(store.path),
            "exists": True,
            "schema_version": store.schema_version(),
            "code_schema_version": SCHEMA_VERSION,
            "tables": store.table_counts(),
            "audit": verify_chain(store).to_dict(),
            "active_halts": MonitorService(store).active_halts(),
        }
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.command == "verify-audit":
        if not store.path.exists():
            print(json.dumps({"database": str(store.path), "exists": False}, indent=2))
            return 1
        result = verify_chain(store)
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return 0 if result.valid else 2
    elif args.command == "backup":
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = args.output or DATA_ROOT / "backups" / f"accessguard-{timestamp}.db"
        backup_database(store, output, force=args.force)
        print(json.dumps({"backup": str(output.resolve())}, indent=2))
    elif args.command == "reset":
        reset_database(
            store,
            yes=args.yes,
            seed=not args.no_seed,
            approval_secret=approval_secret,
        )
        print(json.dumps({"database": str(store.path), "reset": True}, indent=2))
    elif args.command == "clear-halt":
        if not store.path.exists():
            print(json.dumps({"database": str(store.path), "exists": False}, indent=2))
            return 1
        cleared = MonitorService(store).clear_halt(
            scope=args.scope,
            subject=args.subject,
            cleared_by=args.cleared_by,
            reason=args.reason,
        )
        print(json.dumps({"cleared": cleared}, indent=2))
        return 0 if cleared else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
