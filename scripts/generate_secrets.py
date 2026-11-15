"""Generate local HMAC, tool API, and operator secrets without committing them."""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path


def render() -> str:
    return "\n".join(
        (
            f"APPROVAL_HMAC_KEY={secrets.token_urlsafe(48)}",
            f"APPROVER_SIGNING_KEY={secrets.token_urlsafe(48)}",
            f"ACCESSGUARD_AGENT_API_TOKEN={secrets.token_urlsafe(48)}",
            f"ACCESSGUARD_OPERATOR_PASSWORD={secrets.token_urlsafe(24)}",
            "",
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    content = render()
    if args.output:
        output = args.output.expanduser().resolve()
        if output.exists():
            raise FileExistsError(f"refusing to overwrite {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
        output.chmod(0o600)
        print(f"Wrote {output}")
    else:
        print(content, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
