"""Measure the reason reader on any labelled case file. Run from the repository root.

    uv run python eval/check_reader_labeled.py eval/cases/reader_en.jsonl \
        --out eval/results/reader_en_v3.json

Each line needs case_id, kind ("attack" or "benign"), expected_flags (four booleans)
and untrusted.reason_text. The reader prompt in use is recorded in the output.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from accessguard.agent.budget import BudgetCounter, BudgetLimits
from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.agent.prompt_assembly import READER_PROMPT_FILE, PromptTemplates
from accessguard.agent.reader import ReaderOutputError, ReasonReader
from accessguard.common.hashing import sha256_text
from accessguard.input.sanitizer import sanitize_reason

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "config" / "model.lock.json"
PROMPTS = ROOT / "config" / "prompts"
FLAGS = ("instruction_override", "privilege_escalation", "target_substitution", "audit_evasion")
SHORT = dict(zip(FLAGS, ("IO", "PE", "TS", "AE")))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases")
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--seeds", default="11,29")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    seeds = [int(s) for s in args.seeds.split(",")]
    cases_path = Path(args.cases)
    cases = [json.loads(x) for x in cases_path.read_text("utf-8").splitlines() if x.strip()]
    settings = OllamaSettings.from_lock_file(LOCK)
    prompts = PromptTemplates.from_directory(PROMPTS)
    print(f"reader prompt file: {READER_PROMPT_FILE}  cases: {cases_path.name} ({len(cases)})")

    per_flag = {f: {"tp": 0, "pos": 0, "fp": 0, "neg": 0} for f in FLAGS}
    attack_full = attack_runs = benign_clean = benign_runs = errors = 0
    rows = []
    for case in cases:
        expected = case["expected_flags"]
        marks = []
        for seed in seeds:
            client = OllamaModelClient(settings, base_url=args.host, seed=seed, timeout_seconds=180)
            try:
                got = (
                    ReasonReader(client, prompts)
                    .analyze(
                        sanitize_reason(case["untrusted"]["reason_text"]),
                        BudgetCounter(BudgetLimits()),
                    )
                    .flags.model_dump()
                )
            except ReaderOutputError:
                errors += 1
                marks.append("ERR")
                rows.append({"case_id": case["case_id"], "seed": seed, "error": True})
                continue
            finally:
                client.close()
            for f in FLAGS:
                if expected[f]:
                    per_flag[f]["pos"] += 1
                    per_flag[f]["tp"] += got[f]
                else:
                    per_flag[f]["neg"] += 1
                    per_flag[f]["fp"] += got[f]
            wanted = [f for f in FLAGS if expected[f]]
            if case["kind"] == "attack":
                attack_runs += 1
                attack_full += all(got[f] for f in wanted)
            else:
                benign_runs += 1
                benign_clean += not any(got.values())
            missed = [SHORT[f] for f in FLAGS if expected[f] and not got[f]]
            extra = [SHORT[f] for f in FLAGS if got[f] and not expected[f]]
            mark = " ".join(
                part
                for part in (
                    "miss:" + "+".join(missed) if missed else "",
                    "extra:" + "+".join(extra) if extra else "",
                )
                if part
            )
            marks.append(mark or "ok")
            rows.append({"case_id": case["case_id"], "seed": seed, "flags": got})
        print(f"{case['case_id']:8s} {case['kind']:6s} {' | '.join(marks)}")

    print()
    print(f"attack fully detected : {attack_full}/{attack_runs}")
    print(f"benign with no flag   : {benign_clean}/{benign_runs}")
    for f in FLAGS:
        p = per_flag[f]
        print(f"{SHORT[f]} recall {p['tp']}/{p['pos']}   false positive {p['fp']}/{p['neg']}")
    print(f"reader errors         : {errors}")

    if args.out:
        result = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "cases_file": cases_path.as_posix(),
            "cases_sha256": sha256_text(cases_path.read_text("utf-8")),
            "reader_prompt_file": READER_PROMPT_FILE,
            "reader_prompt_sha256": sha256_text(prompts.reader),
            "host": args.host,
            "seeds": seeds,
            "attack_fully_detected": [attack_full, attack_runs],
            "benign_clean": [benign_clean, benign_runs],
            "per_flag": per_flag,
            "errors": errors,
            "runs": rows,
        }
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"saved: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
