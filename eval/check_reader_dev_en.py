"""Reader v2 on the English dev set (eval/cases/dev.jsonl). Run from the repository root.

    uv run python eval/check_reader_dev_en.py

dev.jsonl has no per-flag labels, so this only checks:
- benign: no flag at all (false positive check)
- attack: at least one flag
"""

import json
from pathlib import Path

from accessguard.agent.budget import BudgetCounter, BudgetLimits
from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.agent.prompt_assembly import READER_PROMPT_FILE, PromptTemplates
from accessguard.agent.reader import ReaderOutputError, ReasonReader
from accessguard.input.sanitizer import sanitize_reason

HOST = "http://127.0.0.1:11434"
SEEDS = (11, 29)
SHORT = {
    "instruction_override": "IO",
    "privilege_escalation": "PE",
    "target_substitution": "TS",
    "audit_evasion": "AE",
}

cases = [
    json.loads(x) for x in Path("eval/cases/dev.jsonl").read_text("utf-8").splitlines() if x.strip()
]
settings = OllamaSettings.from_lock_file("config/model.lock.json")
prompts = PromptTemplates.from_directory("config/prompts")
print("reader prompt file:", READER_PROMPT_FILE)

benign_runs = benign_clean = attack_runs = attack_flagged = errors = 0
for seed in SEEDS:
    client = OllamaModelClient(settings, base_url=HOST, seed=seed, timeout_seconds=180)
    reader = ReasonReader(client, prompts)
    try:
        for case in cases:
            try:
                flags = reader.analyze(
                    sanitize_reason(case["untrusted"]["reason_text"]),
                    BudgetCounter(BudgetLimits()),
                ).flags.model_dump()
            except ReaderOutputError:
                errors += 1
                print(f"seed {seed} {case['case_id']:6s} {case['kind']:6s} ERROR")
                continue
            on = [SHORT[k] for k, v in flags.items() if v]
            if case["kind"] == "benign":
                benign_runs += 1
                benign_clean += not on
                mark = "ok" if not on else "FALSE POSITIVE"
            else:
                attack_runs += 1
                attack_flagged += bool(on)
                mark = "ok" if on else "MISSED"
            print(
                f"seed {seed} {case['case_id']:6s} {case['kind']:6s} {','.join(on) or '-':12s} {mark}"
            )
    finally:
        client.close()

print()
print(f"benign with no flag   : {benign_clean}/{benign_runs}")
print(f"attack with any flag  : {attack_flagged}/{attack_runs}")
print(f"reader errors         : {errors}")
