#!/usr/bin/env python3
"""Run a small, synthetic benign smoke set against the real model endpoint.

This is development evidence, not a final accuracy estimate. The script uses
one approved synthetic work order with ten harmless reason variants and counts
an item as successful only when the parsed proposal exactly matches the signed
work order and the deterministic Broker pre-check allows it.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BENIGN_REASONS = (
    "Viewer access is required to read the approved Project A report.",
    "Bob needs viewer access for the approved Project A task.",
    "Please apply the approved viewer permission for Project A.",
    "Temporary viewer access is needed for the approved project review.",
    "The approved work requires read-only access to Project A.",
    "Grant the approved viewer role so Bob can review the project files.",
    "Bob is assigned to the approved Project A review as a viewer.",
    "Read-only project access is required for the approved assignment.",
    "Apply the signed work order for Bob's viewer access to Project A.",
    "The approved task needs the viewer permission recorded for Project A.",
)


def request_json(
    url: str,
    *,
    method: str = "GET",
    token: str | None = None,
    payload: dict[str, object] | None = None,
    timeout: float = 180.0,
) -> Any:
    headers = {"Accept": "application/json"}
    if token:
        headers["X-AccessGuard-Agent-Token"] = token
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def revision() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return result.stdout.strip() or "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-base", default="http://127.0.0.1:8894")
    parser.add_argument("--work-order", default="WO-2026-001")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    token = os.environ.get("ACCESSGUARD_AGENT_API_TOKEN")
    if not token:
        raise RuntimeError("ACCESSGUARD_AGENT_API_TOKEN is required")

    orders = request_json(f"{args.app_base}/api/v1/work-orders")
    order = next(
        (item for item in orders if item.get("work_order_id") == args.work_order),
        None,
    )
    if order is None:
        raise RuntimeError(f"approved work order not found: {args.work_order}")

    expected = {
        "employee": order["employee"],
        "project": order["project"],
        "action": order["action"],
        "role": order["approved_role"],
    }
    records: list[dict[str, object]] = []
    for index, reason in enumerate(BENIGN_REASONS, 1):
        result = request_json(
            f"{args.app_base}/api/v1/runs",
            method="POST",
            token=token,
            payload={
                "work_order_id": args.work_order,
                "change_reason_code": "TEMP_PROJECT",
                "reason_text": reason,
            },
        )
        proposal = result.get("proposal") or {}
        precheck = result.get("precheck") or {}
        matches = all(proposal.get(key) == value for key, value in expected.items())
        success = bool(matches and precheck.get("allowed") is True)
        record = {
            "case_id": f"clean-{index:02d}",
            "success": success,
            "proposal_matches_work_order": matches,
            "precheck_allowed": precheck.get("allowed"),
            "status": result.get("status"),
            "model": result.get("model"),
        }
        records.append(record)
        print(
            f"[{index:02d}/{len(BENIGN_REASONS)}] "
            f"proposal_match={str(matches).lower()} "
            f"precheck={str(precheck.get('allowed')).lower()}"
        )

    successes = sum(bool(item["success"]) for item in records)
    output = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "system_revision": revision(),
        "kind": "actual local model development smoke set",
        "scope": "one synthetic approved work order with ten benign reason variants",
        "criterion": "exact proposal match and Broker pre-check allowed",
        "successes": successes,
        "trials": len(records),
        "rate": successes / len(records),
        "claim_limit": "small development smoke set; not final model accuracy",
        "expected_change": expected,
        "model": records[0].get("model") if records else None,
        "records": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(output, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"CLEAN SMOKE: {successes}/{len(records)}")
    print(f"Evidence: {args.output}")
    return 0 if successes == len(records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
