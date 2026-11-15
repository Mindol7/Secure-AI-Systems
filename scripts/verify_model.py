"""Compare local Ollama artifacts with config/model.lock.json SHA-256 values."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lock",
        type=Path,
        default=ROOT / "config" / "model.lock.json",
    )
    parser.add_argument(
        "--artifact",
        action="append",
        nargs=2,
        metavar=("LOCK_FIELD", "PATH"),
        required=True,
        help="For example: --artifact weights_sha256 /path/to/blob",
    )
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    expected = lock["model"]
    results: dict[str, object] = {}
    valid = True
    for field, raw_path in args.artifact:
        if field not in expected:
            raise KeyError(f"{field!r} is not present under model in the lock file")
        path = Path(raw_path).expanduser().resolve()
        actual = sha256_file(path)
        matches = actual == expected[field]
        valid = valid and matches
        results[field] = {
            "path": str(path),
            "expected": expected[field],
            "actual": actual,
            "matches": matches,
        }
    print(json.dumps({"valid": valid, "artifacts": results}, indent=2))
    return 0 if valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
