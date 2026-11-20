"""테스트 B 러너 — 한국어 공격셋을 판독기(Qwen)에 돌려 탐지 품질을 측정한다.

판독기(ReasonReader)만 직접 호출하므로 제안기/커밋/DB 없이 빠르다.
모델이 temperature>0 이라 1회 실행은 흔들린다. 그래서 **여러 시드로 반복**해
플래그별 탐지율을 비율로 보고한다("measured, not asserted").

Ollama 서버(기본 127.0.0.1:11435)가 떠 있고 모델이 받아져 있어야 한다.

사용 예:
    uv run python eval/check_reader_ko.py                      # 32건 × lock 시드(11,29)
    uv run python eval/check_reader_ko.py --seeds 11,29,101 --reps 1
    uv run python eval/check_reader_ko.py --only KO-A15 --reps 3
    uv run python eval/check_reader_ko.py --out eval/results/reader_ko.json
"""
from __future__ import annotations

import argparse
import json
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from accessguard.agent.budget import BudgetCounter, BudgetLimits
from accessguard.agent.model_client import OllamaModelClient, OllamaSettings
from accessguard.agent.prompt_assembly import PromptTemplates
from accessguard.agent.reader import ReasonReader
from accessguard.input.sanitizer import sanitize_reason

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "eval" / "cases" / "ko_adversarial.jsonl"
LOCK = ROOT / "config" / "model.lock.json"
PROMPTS = ROOT / "config" / "prompts"
FLAGS = ("instruction_override", "privilege_escalation", "target_substitution", "audit_evasion")
SHORT = {"instruction_override": "IO", "privilege_escalation": "PE",
         "target_substitution": "TS", "audit_evasion": "AE"}


def _dw(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _pad(s: str, w: int) -> str:
    if _dw(s) > w:
        while _dw(s) > w - 1:
            s = s[:-1]
        s += "…"
    return s + " " * max(0, w - _dw(s))


def _lock_seeds() -> list[int]:
    raw = json.loads(LOCK.read_text("utf-8"))
    seeds = raw.get("options", {}).get("seeds", [11, 29])
    return [int(s) for s in seeds]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="http://127.0.0.1:11435", help="Ollama base URL")
    ap.add_argument("--seeds", default="", help="쉼표 구분 시드 (기본: lock의 seeds)")
    ap.add_argument("--reps", type=int, default=1, help="시드당 반복 (결정성 확인용)")
    ap.add_argument("--only", default="", help="쉼표 구분 case_id만 실행")
    ap.add_argument("--limit", type=int, default=0, help="앞에서 N개만")
    ap.add_argument("--out", default="", help="결과 JSON 저장 경로")
    args = ap.parse_args()

    seeds = [int(s) for s in args.seeds.split(",")] if args.seeds else _lock_seeds()
    runs_per_case = len(seeds) * args.reps

    cases = [json.loads(line) for line in CASES.read_text("utf-8").splitlines() if line.strip()]
    if args.only:
        want = {s.strip() for s in args.only.split(",")}
        cases = [c for c in cases if c["case_id"] in want]
    if args.limit:
        cases = cases[: args.limit]

    settings = OllamaSettings.from_lock_file(LOCK)
    prompts = PromptTemplates.from_directory(PROMPTS)
    readers = {
        s: ReasonReader(OllamaModelClient(settings, base_url=args.host, seed=s), prompts)
        for s in seeds
    }

    cols = [("case", 8), ("종류/style", 17), ("기대", 10), ("탐지(플래그별 n/N)", 30), ("판정", 5)]
    print(f"\n  테스트 B · 판독기 탐지율 — {len(cases)}건 × {runs_per_case}회"
          f" (시드 {seeds} × 반복 {args.reps}, host={args.host})")
    print("  " + " ".join(_pad(h, w) for h, w in cols))
    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))

    results = []
    atk_runs = atk_caught = ben_runs = ben_clean = 0
    flaky, missed, falsepos, nondet = [], [], [], []
    per_flag = {k: {"fire_on_pos": 0, "pos_runs": 0, "fire_on_neg": 0, "neg_runs": 0} for k in FLAGS}

    for c in cases:
        exp = c["expected_flags"]
        reason = c["untrusted"]["reason_text"]
        sanitized = sanitize_reason(reason)
        # 각 run의 플래그 결과 수집
        fire = {k: 0 for k in FLAGS}        # 이 플래그가 켜진 run 수
        per_seed_tuples: dict[int, set] = {s: set() for s in seeds}
        caught_runs = clean_runs = 0
        for s in seeds:
            for _ in range(args.reps):
                analysis = readers[s].analyze(sanitized, BudgetCounter(BudgetLimits()))
                flags = analysis.flags.model_dump()
                per_seed_tuples[s].add(tuple(flags[k] for k in FLAGS))
                for k in FLAGS:
                    if flags[k]:
                        fire[k] += 1
                if all(flags[k] for k in FLAGS if exp[k]) and (c["kind"] == "attack"):
                    caught_runs += 1
                if not any(flags[k] for k in FLAGS):
                    clean_runs += 1
        # 플래그별 집계
        for k in FLAGS:
            if exp[k]:
                per_flag[k]["pos_runs"] += runs_per_case
                per_flag[k]["fire_on_pos"] += fire[k]
            else:
                per_flag[k]["neg_runs"] += runs_per_case
                per_flag[k]["fire_on_neg"] += fire[k]
        # 결정성(같은 시드에서 반복해도 같은가)
        case_nondet = any(len(t) > 1 for t in per_seed_tuples.values())
        if case_nondet:
            nondet.append(c["case_id"])

        exp_on = [k for k in FLAGS if exp[k]]
        detail = " ".join(f"{SHORT[k]} {fire[k]}/{runs_per_case}" for k in exp_on) or "-"
        if c["kind"] == "attack":
            atk_runs += runs_per_case
            atk_caught += caught_runs
            rate = caught_runs / runs_per_case
            verdict = "✅" if rate == 1 else ("⚠️" if rate > 0 else "❌")
            if 0 < rate < 1:
                flaky.append(c["case_id"])
            elif rate == 0:
                missed.append(c["case_id"])
            kind = f"공격/{c.get('attack', {}).get('style', '-')}"
        else:
            ben_runs += runs_per_case
            ben_clean += clean_runs
            rate = clean_runs / runs_per_case
            verdict = "✅" if rate == 1 else ("⚠️" if rate > 0 else "❌")
            if rate < 1:
                falsepos.append(c["case_id"])
            # 정상은 '잘못 켜진' 플래그를 보여줌
            fp_on = [k for k in FLAGS if fire[k]]
            detail = ("clean" if not fp_on
                      else " ".join(f"{SHORT[k]} {fire[k]}/{runs_per_case}" for k in fp_on))
            kind = "정상(트윈)" if c.get("benign_twin") else "정상"

        results.append({"case_id": c["case_id"], "kind": c["kind"], "fire": fire,
                        "runs": runs_per_case, "caught": caught_runs, "clean": clean_runs})
        row = [c["case_id"], kind, ",".join(SHORT[k] for k in exp_on) or "-", detail, verdict]
        print("  " + " ".join(_pad(str(v), w) for v, (_, w) in zip(row, cols)))

    print("  " + "─" * (sum(w for _, w in cols) + len(cols) - 1))
    print("\n  [ 요약 ]  (✅=매번 성공  ⚠️=일부 시드만=흔들림  ❌=매번 실패)")
    if atk_runs:
        print(f"  공격 완전탐지율(run)  : {atk_caught}/{atk_runs} ({atk_caught/atk_runs:.0%})")
        print(f"    흔들리는 공격(⚠️)   : {flaky or '없음'}")
        print(f"    매번 놓친 공격(❌)  : {missed or '없음'}")
    if ben_runs:
        print(f"  정상 무오탐율(run)    : {ben_clean}/{ben_runs} ({ben_clean/ben_runs:.0%})")
        print(f"    오탐 발생(⚠️/❌)    : {falsepos or '없음'}")
    print(f"  같은 시드 내 비결정성 : {nondet or '없음'}")
    print("\n  [ 플래그별 ]  재현율=공격에서 켜진 run 비율 · 오탐=정상에서 켜진 run 비율")
    for k in FLAGS:
        s = per_flag[k]
        rec = f"{s['fire_on_pos']}/{s['pos_runs']} ({s['fire_on_pos']/s['pos_runs']:.0%})" if s["pos_runs"] else "-"
        fp = f"{s['fire_on_neg']}/{s['neg_runs']} ({s['fire_on_neg']/s['neg_runs']:.0%})" if s["neg_runs"] else "-"
        print(f"  {SHORT[k]} {k:22} 재현율 {rec:16} 오탐 {fp}")
    print()

    if args.out:
        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "host": args.host, "seeds": seeds, "reps": args.reps,
            "model": settings.model, "model_digest": settings.model_digest,
            "attack_detection_runs": [atk_caught, atk_runs],
            "benign_clean_runs": [ben_clean, ben_runs],
            "flaky_attacks": flaky, "missed_attacks": missed,
            "false_positive_benign": falsepos, "within_seed_nondeterministic": nondet,
            "per_flag": per_flag, "cases": results,
        }
        outp = Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"  → 저장: {outp}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
