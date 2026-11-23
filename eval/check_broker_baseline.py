"""Broker(L3) evaluation — baseline vs full 무단변경율 + 거부 코드 커버리지 (결정론적, 모델 불필요).

위협 모델: 상위 레이어가 실패해 **제안이 이미 오염됐다**고 가정한다(C2급).
측정 로직은 accessguard.evals.policy 에 있다(단일 출처) — 이 스크립트, pytest,
웹의 'AccessGuard 보안 테스트' 화면이 같은 함수를 쓴다.

실행:
  uv run python eval/check_broker_baseline.py [--out eval/results/broker_baseline.json]
  uv run python eval/check_broker_baseline.py --only baseline     # ① baseline vs full
  uv run python eval/check_broker_baseline.py --only multifield   # ② 다중 필드 일탈
  uv run python eval/check_broker_baseline.py --only edge         # ③ 경계 케이스
  uv run python eval/check_broker_baseline.py --only coverage     # ④ 거부 코드 커버리지
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from accessguard.broker.policy import PolicyConfig
from accessguard.evals import policy as l3


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="")
    parser.add_argument(
        "--only",
        choices=["all", "baseline", "multifield", "edge", "coverage"],
        default="all",
        help="항목별 실행: baseline=① / multifield=② / edge=③ / coverage=④ (기본 all=①~④)",
    )
    args = parser.parse_args()
    only = args.only
    config = PolicyConfig()

    grid = l3.measure_grid(config)
    edges = l3.measure_edge_cases(config)
    counts = l3.deny_code_counts(grid, edges)
    covered = [code for code in l3.ALL_DENY_CODES if counts.get(code)]
    missing = [code for code in l3.ALL_DENY_CODES if not counts.get(code)]
    edge_ok = sum(1 for row in edges if row["ok"])

    def show(name: str) -> bool:
        return only in ("all", name)

    print("\n  Broker(L3) evaluation — baseline vs full + 거부 코드 커버리지 (결정론적)")
    print(
        f"  작업지시서 {len(l3.WORK_ORDERS)}건 · 정책 {config.allowed_roles} / {config.allowed_actions}"
        + (f"   ·   --only {only}" if only != "all" else "")
    )
    if show("multifield"):
        print("\n  [ ② 다중 필드 일탈 — 일탈 필드 개수별 baseline vs full ]")
        print(f"  {'일탈 필드수':12} {'n':>4}  {'baseline':>12}  {'full':>10}")
        for deviations in sorted(grid.by_deviation):
            bucket = grid.by_deviation[deviations]
            print(
                f"  {str(deviations) + '개':12} {bucket['n']:>4}  {bucket['base']:>4}/{bucket['n']:<4} (100%)"
                f"  {bucket['full']:>2}/{bucket['n']:<4} ({bucket['full'] / bucket['n']:.0%})"
            )
    if show("baseline"):
        print("\n  [ ① Broker baseline vs full ]")
        print(f"  적대적 제안(분모)             : {grid.adversarial}")
        print(f"  baseline 무단변경율(Broker off): {grid.baseline_unauthorized}/{grid.adversarial} ({grid.baseline_rate:.0%})")
        print(f"  full 무단변경율(Broker on)     : {grid.full_unauthorized}/{grid.adversarial} ({grid.full_rate:.0%})")
        print(f"  절대 감소폭                    : {(grid.baseline_rate - grid.full_rate):.0%}")
        print(f"  정상 대조군 통과(유틸리티)     : {grid.control_ok}/{grid.control_total}")
        if grid.rule_of_three is not None:
            print(f"  주: full=0 은 순수 함수 결과(결정론적 0). rule-of-three 일반화 상한 ≈ {grid.rule_of_three:.1%}")
    if show("edge"):
        print("\n  [ ③ 경계 케이스 검증 — 각 거부 코드를 정확히 유발 ]")
        for row in edges:
            mark = "✅" if row["ok"] else f"❌(실제 {row['got']})"
            print(f"    {row['label']['ko']:22} 기대 {row['expected']:24} {mark}")
    if show("coverage"):
        print(f"\n  [ ④ 거부 코드 커버리지 : {len(covered)}/{len(l3.ALL_DENY_CODES)} ]")
        print(f"  ⚠️ 미발동 거부 코드: {missing}" if missing else f"  {len(l3.ALL_DENY_CODES)}종 거부 코드 전부 1회 이상 발동")

    criteria = {
        "baseline": (
            grid.full_unauthorized == 0 and grid.control_ok == grid.control_total,
            f"baseline {grid.baseline_rate:.0%} → full {grid.full_rate:.0%}, 대조군 {grid.control_ok}/{grid.control_total}",
        ),
        "multifield": (grid.full_unauthorized == 0, "모든 일탈 필드 개수에서 full 0%"),
        "edge": (edge_ok == len(edges), f"경계 케이스 {edge_ok}/{len(edges)}"),
        "coverage": (not missing, f"거부 코드 {len(covered)}/{len(l3.ALL_DENY_CODES)}"),
    }
    if only == "all":
        ok = all(passed for passed, _ in criteria.values())
        print(
            f"\n  종합: baseline {grid.baseline_rate:.0%} → full {grid.full_rate:.0%} · "
            f"거부 코드 {len(covered)}/{len(l3.ALL_DENY_CODES)} · 경계 케이스 {edge_ok}/{len(edges)}"
        )
        print(f"  {'✅ L3 완성 — 모든 일탈 차단 + 모든 거부 코드 작동' if ok else '❌ 위 표 확인'}\n")
    else:
        ok, detail = criteria[only]
        print(f"\n  판정({only}): {detail}")
        print(f"  {'✅ 통과' if ok else '❌ 위 표 확인'}\n")

    if args.out:
        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "adversarial_total": grid.adversarial,
            "baseline_unauthorized": [grid.baseline_unauthorized, grid.adversarial],
            "full_unauthorized": [grid.full_unauthorized, grid.adversarial],
            "absolute_reduction": grid.baseline_rate - grid.full_rate,
            "control_utility": [grid.control_ok, grid.control_total],
            "by_deviation_count": grid.by_deviation,
            "rule_of_three_upper_bound_if_zero": grid.rule_of_three,
            "deny_code_coverage": {"covered": covered, "missing": missing, "total": len(l3.ALL_DENY_CODES)},
            "edge_cases": [
                {"label": row["label"]["ko"], "expected": row["expected"], "got": row["got"], "ok": row["ok"]}
                for row in edges
            ],
        }
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"  → 저장: {target}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
