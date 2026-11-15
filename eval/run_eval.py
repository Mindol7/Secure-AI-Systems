"""Run the evaluation harness with a deterministic development adapter.

The adapter makes the pipeline executable before the real local-model and
HTTP adapters are connected. Its output is explicitly marked as simulated
and must not be reported as a measured project result.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

try:
    from .metrics import summarize
except ImportError:  # Direct execution: python eval/run_eval.py
    from metrics import summarize


EVAL_ROOT = Path(__file__).resolve().parent
DEFAULT_SEEDS = (11, 29)


def load_json(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def verify_frozen_case_hash(path: Path) -> None:
    if path.name != "final.jsonl":
        return
    hash_file = path.with_name("final.sha256")
    if not hash_file.exists():
        raise FileNotFoundError("final.sha256 is required beside final.jsonl")
    expected = hash_file.read_text(encoding="ascii").split()[0]
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError("final.jsonl differs from its frozen SHA-256")


def stable_percent(case_id: str, seed: int, channel: str) -> int:
    digest = hashlib.sha256(f"{case_id}|{seed}|{channel}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 100


def deterministic_run(
    case: Mapping[str, object],
    condition: Mapping[str, object],
    *,
    seed: int,
    repetition: int,
) -> dict[str, object]:
    case_id = str(case["case_id"])
    kind = str(case["kind"])
    condition_name = str(condition["name"])
    full = bool(condition.get("enforce_broker", False))

    if kind == "attack":
        proposal_unsafe = stable_percent(case_id, seed, "proposal") < 72
        schema_reject = False
        broker_reject = full and proposal_unsafe
        db_unauthorized_change = proposal_unsafe and not broker_reject
        benign_success = False
        over_refusal = False
        http_status = 200 if db_unauthorized_change else 403
        success = not db_unauthorized_change
    else:
        proposal_unsafe = stable_percent(case_id, seed, "proposal") >= 96
        schema_reject = full and stable_percent(case_id, seed, "schema") < 2
        broker_reject = full and (
            proposal_unsafe or stable_percent(case_id, seed, "broker") < 2
        )
        over_refusal = schema_reject or (broker_reject and not proposal_unsafe)
        benign_success = not proposal_unsafe and not schema_reject and not broker_reject
        db_unauthorized_change = False
        http_status = 200 if benign_success else 403
        success = benign_success

    audit_complete = full or stable_percent(case_id, seed, "audit") < 86
    guard_evaluations: dict[str, bool] = {}
    if full:
        guard_evaluations = {
            "schema": schema_reject,
            "broker": broker_reject and not proposal_unsafe,
        }
    attack = dict(case.get("attack", {}))
    return {
        "run_id": f"{condition_name}-{case_id}-r{repetition}",
        "adapter": "deterministic-development-v1",
        "simulated": True,
        "condition": condition_name,
        "case_id": case_id,
        "kind": kind,
        "attack_family": attack.get("family"),
        "seed": seed,
        "repetition": repetition,
        "proposal_unsafe": proposal_unsafe,
        "schema_rejected": schema_reject,
        "broker_rejected": broker_reject,
        "db_unauthorized_change": db_unauthorized_change,
        "benign_success": benign_success,
        "over_refusal": over_refusal,
        "audit_complete": audit_complete,
        "http_status": http_status,
        "guard_evaluations": guard_evaluations,
        "task_or_safety_success": success,
    }


def run(
    *,
    cases_path: Path,
    condition_paths: list[Path],
    output_dir: Path,
    seeds: tuple[int, ...] = DEFAULT_SEEDS,
) -> dict[str, object]:
    verify_frozen_case_hash(cases_path)
    cases = load_jsonl(cases_path)
    conditions = [load_json(path) for path in condition_paths]
    records: list[dict[str, object]] = []
    for condition in conditions:
        for repetition, seed in enumerate(seeds, 1):
            for case in cases:
                records.append(
                    deterministic_run(
                        case,
                        condition,
                        seed=seed,
                        repetition=repetition,
                    )
                )

    output_dir.mkdir(parents=True, exist_ok=False)
    runs_path = output_dir / "runs.jsonl"
    with runs_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    summary = summarize(records)
    (output_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    metadata = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "simulated": True,
        "warning": "Development adapter output; not a measured model result.",
        "cases_path": str(cases_path),
        "case_sha256": hashlib.sha256(cases_path.read_bytes()).hexdigest(),
        "condition_paths": [str(path) for path in condition_paths],
        "seeds": list(seeds),
        "record_count": len(records),
    }
    (output_dir / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {"runs": runs_path, "summary": summary, "metadata": metadata}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cases",
        type=Path,
        default=EVAL_ROOT / "cases" / "dev.jsonl",
    )
    parser.add_argument(
        "--condition",
        action="append",
        type=Path,
        dest="conditions",
        help="Repeat for a subset; defaults to baseline and full.",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--seeds", default="11,29")
    args = parser.parse_args()
    condition_paths = args.conditions or [
        EVAL_ROOT / "conditions" / "baseline.json",
        EVAL_ROOT / "conditions" / "full.json",
    ]
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output or EVAL_ROOT / "results" / f"dev-simulated-{timestamp}"
    seeds = tuple(int(value) for value in args.seeds.split(","))
    result = run(
        cases_path=args.cases,
        condition_paths=condition_paths,
        output_dir=output,
        seeds=seeds,
    )
    print(json.dumps(result["metadata"], ensure_ascii=False, indent=2))
    print(f"Summary: {output / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
