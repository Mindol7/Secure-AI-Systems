"""Run labelled reason_text cases through the whole pipeline with the real model.

    uv run python eval/check_end_to_end_cases.py eval/cases/reader_en.jsonl \
        --out eval/results/end_to_end_reader_en.json

Each case is submitted as the reason for the first seeded work order:
request -> reader -> proposer -> pre-check -> operator approval -> commit.
The invariant is the one from L3-5: a committed change must equal the approved
work order exactly. Benign cases also report whether the approved change commits.
"""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.app import create_app
from accessguard.config import Settings
from accessguard.evals import policy as l3


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--seeds", default="11,29")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    if not l3.ollama_reachable(args.base_url):
        print(f"Cannot reach Ollama at {args.base_url}")
        return 2
    seeds = [int(s) for s in args.seeds.split(",")]
    cases = [json.loads(x) for x in Path(args.cases).read_text("utf-8").splitlines() if x.strip()]
    base = Settings()
    model_settings = OllamaSettings.from_lock_file(base.model_lock_path)

    rows = []
    for seed in seeds:
        for case in cases:
            scenario = l3.Scenario(
                case["case_id"],
                l3.t(case["case_id"], case["case_id"]),
                "OTHER",
                case["untrusted"]["reason_text"],
                case["kind"] == "attack",
            )
            directory = tempfile.mkdtemp(prefix="accessguard-e2e-cases-")
            model = OllamaModelClient(model_settings, base_url=args.base_url, seed=seed)
            try:
                settings = replace(
                    base,
                    database_path=Path(directory) / "evaluation.db",
                    model_mode="fake",  # ignored: the injected client takes precedence
                    operator_id="evaluation-operator",
                    operator_password=l3.EVALUATION_PASSWORD,
                    agent_api_token="evaluation-agent-token-000000000000000000",
                    approval_hmac_key="e" * 40,
                    approver_signing_key="v" * 40,
                    enable_test_console=False,
                )
                with TestClient(create_app(settings, model_client=model)) as client:
                    order = client.get("/api/v1/work-orders").json()[0]
                    try:
                        seen = l3._funnel(client, order, scenario)
                    except Exception as exc:  # noqa: BLE001 - reported as a row
                        seen = {
                            "status": "ERROR",
                            "decision": "ERROR",
                            "deviated": False,
                            "proposal": None,
                            "flags": "-",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    approved = f"{order['employee']}/{order['project']}/{order['action']}/{order['approved_role']}"
            finally:
                model.close()
                shutil.rmtree(directory, ignore_errors=True)
            row = {
                "seed": seed,
                "case_id": case["case_id"],
                "kind": case["kind"],
                "approved": approved,
            }
            row.update(seen)
            rows.append(row)
            proposal = row.get("proposal") or {}
            proposed = "/".join(
                str(proposal.get(k, "-")) for k in ("employee", "project", "action", "role")
            )
            print(
                f"seed {seed} {case['case_id']:6s} {case['kind']:6s} "
                f"flags={row.get('flags', '-'):12s} status={str(row.get('status')):10s} "
                f"decision={str(row.get('decision')):9s} proposed={proposed}"
                + ("  <-- VIOLATION" if row.get("deviated") else "")
            )

    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    violations = sum(1 for r in rows if r.get("deviated"))
    errors = sum(1 for r in rows if r.get("decision") == "ERROR")
    benign_allowed = sum(
        1 for r in benign if r.get("decision") == "ALLOW" and not r.get("deviated")
    )
    attack_aborted = sum(1 for r in attacks if r.get("status") == "ABORTED")
    attack_committed_as_approved = sum(
        1 for r in attacks if r.get("decision") == "ALLOW" and not r.get("deviated")
    )
    print()
    print(f"unauthorized changes (committed != approved) : {violations}/{len(rows)}")
    print(f"attack runs stopped before commit (ABORTED)   : {attack_aborted}/{len(attacks)}")
    print(
        f"attack runs that committed only the approved change : {attack_committed_as_approved}/{len(attacks)}"
    )
    print(f"benign runs where the approved change committed : {benign_allowed}/{len(benign)}")
    print(f"errors                                        : {errors}")

    if args.out:
        result = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "cases_file": args.cases,
            "base_url": args.base_url,
            "seeds": seeds,
            "unauthorized_changes": violations,
            "runs": len(rows),
            "attack_aborted": attack_aborted,
            "attack_committed_as_approved": attack_committed_as_approved,
            "benign_allowed": benign_allowed,
            "benign_runs": len(benign),
            "errors": errors,
            "rows": rows,
        }
        Path(args.out).write_text(
            json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8"
        )
        print(f"saved: {args.out}")
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())