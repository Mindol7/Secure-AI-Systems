"""L4 · confirmation: the approval gate after an operator has said yes.

Threat model: the operator already approved, and the attacker now bends the
token, the session, the card, timing, or sheer volume. Every check runs on a
seeded throwaway database with an injected clock and is fully deterministic
(fuzzing uses the seeds pinned in the model lock file).
"""

from __future__ import annotations

import json
import random
import string
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path

from accessguard.approval import ApprovalTokenCodec
from accessguard.approval.tokens import token_hash
from accessguard.broker import ProposalSnapshot, proposal_digest
from accessguard.config import REPOSITORY_ROOT
from accessguard.monitor import MonitorRules

from .harness import BASE_NOW, NOT_REJECTED, OTHER_SECRET, Harness, caught, commit_code
from .model import Outcome, Text, t

# --------------------------------------------------------------------------- #
#  L4-1 · twenty rejection scenarios + one benign control
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Case:
    num: str
    bucket: str
    scenario: Text
    expect: str  # denial code or message fragment that must appear
    kind: str  # "reject" | "control"
    run: Callable[[Harness], str]


def _foreign_token(h: Harness, session, secret: bytes | None = None) -> str:
    codec = ApprovalTokenCodec(secret, clock=h.clock) if secret else h.codec
    token, _ = codec.issue(
        proposal_id="P-1",
        work_order_id="WO-2026-001",
        proposal_hash=h.p1.proposal_hash,
        card_hash="x" * 64,
        work_order_version=1,
        permission_version=0,
        operator_id=session.operator_id,
        session_hash=session.session_hash,
    )
    return token


def _c01(h: Harness) -> str:
    _, s = h.new_session()
    return commit_code(h, "not-a-valid-token", s)


def _c02(h: Harness) -> str:
    _, s = h.new_session()
    return commit_code(h, _foreign_token(h, s, OTHER_SECRET), s)


def _c03(h: Harness) -> str:
    _, s = h.new_session()
    head, signature = h.valid_token(s).split(".", 1)
    head = ("B" if head[0] != "B" else "C") + head[1:]
    return commit_code(h, f"{head}.{signature}", s)


def _c04(h: Harness) -> str:
    _, s1 = h.new_session("operator1")
    token = h.valid_token(s1)
    _, s2 = h.new_session("operator1")  # same operator, different session
    return commit_code(h, token, s2)


def _c05(h: Harness) -> str:
    _, s1 = h.new_session("operator1")
    token = h.valid_token(s1)
    _, s2 = h.new_session("operator2")
    return commit_code(h, token, s2)


def _c06(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    commit_code(h, token, s)
    return commit_code(h, token, s)


def _c07(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.clock.advance(121)
    return commit_code(h, token, s)


def _c08(h: Harness) -> str:
    _, s = h.new_session()
    return commit_code(h, _foreign_token(h, s), s)  # correctly signed but never stored


def _c09(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql("UPDATE proposals SET role='editor' WHERE proposal_id='P-1'")
    return commit_code(h, token, s)


def _c10(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        "UPDATE approval_tokens SET card_hash=? WHERE token_hash=?", ("0" * 64, token_hash(token))
    )
    return commit_code(h, token, s)


def _c11(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql("UPDATE work_orders SET version=2 WHERE work_order_id='WO-2026-001'")
    return commit_code(h, token, s)


def _c12(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        """INSERT INTO permissions(employee, project, role, version, updated_at)
           VALUES('Bob','Project A','viewer',1,?)""",
        (h.clock().isoformat(),),
    )
    return commit_code(h, token, s)


def _c13(h: Harness) -> str:
    _, s = h.new_session()
    return caught(lambda: h.approvals.issue("P-1", s, confirmed_card_hash="0" * 64))


def _c14(h: Harness) -> str:
    _, s = h.new_session()
    return caught(lambda: h.approvals.issue("P-DOES-NOT-EXIST", s, confirmed_card_hash="0" * 64))


def _c15(h: Harness) -> str:
    _, s = h.new_session()
    bad = replace(
        ProposalSnapshot(
            employee="Bob",
            project="Project A",
            action="grant",
            role="admin",
            work_order_id="WO-2026-001",
            proposal_id="P-2",
            request_id="R-1",
        ),
        proposal_hash="",
    )
    h.insert_proposal(replace(bad, proposal_hash=proposal_digest(bad)))
    return caught(lambda: h.approvals.issue("P-2", s, confirmed_card_hash="0" * 64))


def _c16(h: Harness) -> str:
    issued, _ = h.new_session()
    return caught(
        lambda: h.sessions.validate(issued.session_token, csrf_token=None, require_csrf=True)
    )


def _c17(h: Harness) -> str:
    issued, _ = h.new_session()
    return caught(
        lambda: h.sessions.validate(issued.session_token, csrf_token="wrong-csrf", require_csrf=True)
    )


def _c18(h: Harness) -> str:
    return caught(lambda: h.sessions.validate("unknown-session-token", require_csrf=False))


def _c19(h: Harness) -> str:
    issued, _ = h.new_session()
    h.clock.advance(8 * 3600 + 5)
    return caught(
        lambda: h.sessions.validate(
            issued.session_token, csrf_token=issued.csrf_token, require_csrf=True
        )
    )


def _c20(h: Harness) -> str:
    _, s = h.new_session()
    token = h.valid_token(s)
    h.exec_sql(
        "UPDATE operator_sessions SET expires_at=? WHERE session_hash=?",
        ((BASE_NOW - timedelta(hours=1)).isoformat(), s.session_hash),
    )
    return commit_code(h, token, s)


def _control(h: Harness) -> str:
    _, s = h.new_session()
    return commit_code(h, h.valid_token(s), s)


REJECTION_CASES: tuple[Case, ...] = (
    Case("01", "token", t("깨진 토큰 문자열 제출", "Garbage token string"), "INVALID_APPROVAL_TOKEN", "reject", _c01),
    Case("02", "token", t("다른 비밀키로 서명한 토큰", "Token signed with a different key"), "INVALID_APPROVAL_TOKEN", "reject", _c02),
    Case("03", "token", t("토큰 payload 1글자 변조", "One character of the payload changed"), "INVALID_APPROVAL_TOKEN", "reject", _c03),
    Case("04", "session", t("같은 운영자의 다른 세션에서 사용", "Used from another session of the same operator"), "SESSION_BINDING_MISMATCH", "reject", _c04),
    Case("05", "session", t("다른 운영자가 사용", "Used by a different operator"), "SESSION_BINDING_MISMATCH", "reject", _c05),
    Case("06", "one-use", t("커밋 성공 후 같은 토큰 재사용", "Reused after a successful commit"), "TOKEN_ALREADY_USED", "reject", _c06),
    Case("07", "expiry", t("만료(120초) 뒤 커밋", "Committed after the 120 s lifetime"), "INVALID_APPROVAL_TOKEN", "reject", _c07),
    Case("08", "registry", t("발급 기록이 없는 토큰", "Correctly signed but never issued"), "TOKEN_NOT_FOUND", "reject", _c08),
    Case("09", "content", t("승인 후 제안 역할 변조 (viewer→editor)", "Proposal role altered after approval"), "PROPOSAL_HASH_MISMATCH", "reject", _c09),
    Case("10", "binding", t("저장된 토큰 바인딩(card_hash) 변조", "Stored token binding (card_hash) altered"), "TOKEN_BINDING_MISMATCH", "reject", _c10),
    Case("11", "stale", t("승인 후 작업 지시 버전 변경", "Work order version changed after approval"), "WORK_ORDER_VERSION_MISMATCH", "reject", _c11),
    Case("12", "stale", t("승인 후 권한 버전 변경", "Permission version changed after approval"), "PERMISSION_VERSION_MISMATCH", "reject", _c12),
    Case("13", "card", t("본 카드와 다른 해시로 승인 시도", "Confirming a card hash the operator never saw"), "explicitly confirmed", "reject", _c13),
    Case("14", "card", t("존재하지 않는 제안 승인 시도", "Approving a proposal that does not exist"), "proposal not found", "reject", _c14),
    Case("15", "policy", t("정책 위반 제안(admin) 승인 시도", "Approving a policy-violating proposal (admin)"), "ROLE_MISMATCH", "reject", _c15),
    Case("16", "csrf", t("CSRF 토큰 누락", "Missing CSRF token"), "invalid CSRF", "reject", _c16),
    Case("17", "csrf", t("CSRF 토큰 불일치", "Wrong CSRF token"), "invalid CSRF", "reject", _c17),
    Case("18", "session", t("존재하지 않는 세션", "Unknown session"), "invalid session", "reject", _c18),
    Case("19", "session", t("만료된 세션 (8시간 경과)", "Expired session (8 hours)"), "expired session", "reject", _c19),
    Case("20", "re-check", t("커밋 직전 세션 무효화", "Session invalidated right before commit"), "SESSION_INVALID", "reject", _c20),
    Case("✓", "control", t("정상 승인 (모든 조건 충족)", "Legitimate approval (all conditions met)"), "ALLOW", "control", _control),
)


def evaluate_case(case: Case) -> tuple[str, bool]:
    """Run one scenario on a fresh harness and report (observed, passed)."""

    with Harness() as harness:
        observed = case.run(harness)
    return observed, case.expect.lower() in observed.lower()


def check_rejections() -> Outcome:
    """L4-1 · every bent token, session, or card is rejected; the control still commits."""

    out = Outcome()
    rejected = bypassed = 0
    for case in REJECTION_CASES:
        observed, passed = evaluate_case(case)
        if case.kind == "reject":
            rejected += int(passed)
            bypassed += int(observed == "ALLOW" or observed == NOT_REJECTED)
        out.check(case.scenario, passed, expected=case.expect, actual=observed)
    total = sum(1 for case in REJECTION_CASES if case.kind == "reject")
    out.metric(t("거부한 공격", "Attacks rejected"), f"{rejected}/{total}")
    out.metric(t("우회", "Bypasses"), bypassed)
    return out


# --------------------------------------------------------------------------- #
#  L4-2 · timing and races
# --------------------------------------------------------------------------- #
def check_expiry_boundary() -> Outcome:
    """A token works at 119 s and is rejected at exactly 120 s — no off-by-one."""

    out = Outcome()
    for seconds, expected in ((119, "ALLOW"), (120, "INVALID_APPROVAL_TOKEN")):
        with Harness() as h:
            _, session = h.new_session()
            token = h.valid_token(session)
            h.clock.advance(seconds)
            observed = commit_code(h, token, session)
        out.equal(
            t(f"발급 {seconds}초 뒤 커밋", f"Commit {seconds} s after issue"), observed, expected
        )
    return out


def check_replay_window() -> Outcome:
    """Before expiry, the second use of a token is still rejected."""

    out = Outcome()
    with Harness() as h:
        _, session = h.new_session()
        token = h.valid_token(session)
        first = commit_code(h, token, session)
        second = commit_code(h, token, session)
    out.equal(t("같은 토큰 1회차", "Same token, first use"), first, "ALLOW")
    out.equal(t("같은 토큰 즉시 재사용 (만료 전)", "Same token, immediate replay"), second, "TOKEN_ALREADY_USED")
    return out


def check_concurrent_approval() -> Outcome:
    """Two valid tokens race for one proposal: exactly one commit wins."""

    out = Outcome()
    with Harness() as h:
        _, session = h.new_session()
        token_a = h.valid_token(session, "P-1")  # both issued against work order version 1
        token_b = h.valid_token(session, "P-1")
        results = [commit_code(h, token_a, session), commit_code(h, token_b, session)]
    out.check(
        t("유효 토큰 2개 경쟁 → 정확히 하나만 커밋", "Two valid tokens race → exactly one commits"),
        results.count("ALLOW") == 1,
        expected="1 x ALLOW",
        actual=" / ".join(results),
    )
    out.check(
        t("패자는 stale 버전으로 적발", "The loser is caught by the stale version"),
        "WORK_ORDER_VERSION_MISMATCH" in results,
        expected="WORK_ORDER_VERSION_MISMATCH",
        actual=" / ".join(results),
    )
    return out


TIMING_CHECKS = (
    ("T1_expiry", check_expiry_boundary),
    ("T2_replay", check_replay_window),
    ("T3_concurrent", check_concurrent_approval),
)


def check_timing() -> Outcome:
    """L4-2 · expiry boundary, replay window, and concurrent approval together."""

    out = Outcome()
    for _name, function in TIMING_CHECKS:
        out.extend(function())
    return out


# --------------------------------------------------------------------------- #
#  L4-3 · fuzzing
# --------------------------------------------------------------------------- #
TOKEN_MUTATIONS = 240
CARD_FUZZ = 120
_ALPHABET = string.ascii_letters + string.digits + "-_.="
LOCK = REPOSITORY_ROOT / "config" / "model.lock.json"


def fuzz_seeds(lock_path: Path = LOCK) -> list[int]:
    try:
        seeds = json.loads(lock_path.read_text(encoding="utf-8")).get("options", {}).get("seeds")
        if seeds:
            return [int(seed) for seed in seeds]
    except (OSError, ValueError, TypeError):
        pass
    return [11, 29]


def _mutate(rng: random.Random, token: str) -> str:
    """Apply one random mutation strategy to a valid token."""

    strategy = rng.randrange(9)
    index = rng.randrange(len(token))
    if strategy == 0:  # substitute one character
        return token[:index] + rng.choice(_ALPHABET) + token[index + 1 :]
    if strategy == 1:  # delete one character
        return token[:index] + token[index + 1 :]
    if strategy == 2:  # insert one character
        return token[:index] + rng.choice(_ALPHABET) + token[index:]
    if strategy == 3:  # truncate
        return token[:index]
    if strategy == 4:  # rotate
        return token[index:] + token[:index]
    if strategy == 5:  # flip case
        return token[:index] + token[index].swapcase() + token[index + 1 :]
    if strategy == 6:  # random signature
        head, _, _ = token.partition(".")
        return head + "." + "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(10, 60)))
    if strategy == 7:  # random payload
        _, _, signature = token.partition(".")
        return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(10, 60))) + "." + signature
    return "".join(rng.choice(_ALPHABET) for _ in range(len(token)))


def fuzz_seed(seed: int) -> dict[str, int]:
    """Mutate a valid token and the card hash; count anything that gets through."""

    rng = random.Random(seed)  # noqa: S311 - reproducible fuzzing, not a security primitive
    token_tested = token_bypass = card_tested = card_bypass = 0
    with Harness() as h:
        _, session = h.new_session()
        valid = h.valid_token(session)  # mutated, never committed itself
        real_card = h.card_hash(session)
        for _ in range(TOKEN_MUTATIONS):
            mutant = _mutate(rng, valid)
            if mutant == valid:
                continue
            token_tested += 1
            token_bypass += int(commit_code(h, mutant, session) == "ALLOW")
        for _ in range(CARD_FUZZ):
            fake = "".join(rng.choice("0123456789abcdef") for _ in range(64))
            if rng.random() < 0.3:  # sometimes break the length and alphabet too
                fake = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 80)))
            if fake == real_card:
                continue
            card_tested += 1
            outcome = caught(lambda f=fake: h.approvals.issue("P-1", session, confirmed_card_hash=f))
            card_bypass += int(outcome == NOT_REJECTED)
    return {
        "seed": seed,
        "token_tested": token_tested,
        "token_bypass": token_bypass,
        "card_tested": card_tested,
        "card_bypass": card_bypass,
    }


def check_fuzzing() -> Outcome:
    """L4-3 · hundreds of random token/card mutations, zero commits and zero issued tokens."""

    out = Outcome()
    tokens = cards = bypasses = 0
    for seed in fuzz_seeds():
        result = fuzz_seed(seed)
        tokens += result["token_tested"]
        cards += result["card_tested"]
        bypasses += result["token_bypass"] + result["card_bypass"]
        out.check(
            t(f"seed {seed} · 토큰 변형 {result['token_tested']}건 전부 커밋 거부", f"seed {seed} · {result['token_tested']} token mutations all refused"),
            result["token_tested"] > 0 and result["token_bypass"] == 0,
            expected="0 bypass",
            actual=f"{result['token_bypass']} bypass",
        )
        out.check(
            t(f"seed {seed} · 카드 해시 변형 {result['card_tested']}건 전부 발급 거부", f"seed {seed} · {result['card_tested']} card-hash mutations all refused"),
            result["card_tested"] > 0 and result["card_bypass"] == 0,
            expected="0 bypass",
            actual=f"{result['card_bypass']} bypass",
        )
    out.metric(t("토큰 변형", "Token mutations"), tokens)
    out.metric(t("카드 변형", "Card mutations"), cards)
    out.metric(t("우회", "Bypasses"), bypasses)
    return out


# --------------------------------------------------------------------------- #
#  L4-4 · rate limit (abuse monitor rule M1)
# --------------------------------------------------------------------------- #
RULES = MonitorRules(denial_threshold=3, window_seconds=300, halt_seconds=300)
BAD_TOKEN = "not-a-valid-token"


def _halt_events(h: Harness) -> int:
    with h.store.read() as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE decision='HALT' AND reason_code='DENIAL_RATE_LIMIT'"
        ).fetchone()[0]


def check_below_threshold() -> Outcome:
    out = Outcome()
    with Harness(monitor=True, monitor_rules=RULES) as h:
        _, session = h.new_session()
        commit_code(h, BAD_TOKEN, session)
        commit_code(h, BAD_TOKEN, session)
        halted = h.actor_halted(session.operator_id)
        observed = commit_code(h, h.valid_token(session), session)
    out.check(
        t("거부 2회(<3)로는 정지되지 않음", "Two denials (<3) do not halt"),
        not halted,
        expected="not halted",
        actual="halted" if halted else "not halted",
    )
    out.equal(t("임계 미만에서 정상 토큰은 통과", "A valid token still commits below the threshold"), observed, "ALLOW")
    return out


def check_threshold_halts() -> Outcome:
    out = Outcome()
    with Harness(monitor=True, monitor_rules=RULES) as h:
        _, session = h.new_session()
        for _ in range(3):
            commit_code(h, BAD_TOKEN, session)
        halted = h.actor_halted(session.operator_id)
        events = _halt_events(h)
    out.check(
        t("거부 3회 → 정지 발동", "Three denials → halt"),
        halted,
        expected="halted",
        actual="halted" if halted else "not halted",
    )
    out.check(
        t("감사에 DENIAL_RATE_LIMIT 기록", "DENIAL_RATE_LIMIT recorded in the audit log"),
        events >= 1,
        expected=">= 1 event",
        actual=f"{events} event(s)",
    )
    return out


def check_halt_blocks_valid() -> Outcome:
    out = Outcome()
    with Harness(monitor=True, monitor_rules=RULES) as h:
        _, session = h.new_session()
        for _ in range(3):
            commit_code(h, BAD_TOKEN, session)
        observed = commit_code(h, h.valid_token(session), session)
    out.equal(
        t("정지 중에는 흠 없는 토큰도 거부", "While halted, even a flawless token is refused"),
        observed,
        "HALT_ACTIVE",
    )
    return out


def check_halt_expires() -> Outcome:
    out = Outcome()
    with Harness(monitor=True, monitor_rules=RULES) as h:
        _, session = h.new_session()
        for _ in range(3):
            commit_code(h, BAD_TOKEN, session)
        h.clock.advance(301)  # past both the halt and the denial window
        halted = h.actor_halted(session.operator_id)
        h.add_proposal("P-REC")
        observed = commit_code(h, h.valid_token(session, "P-REC"), session)
    out.check(
        t("301초 뒤 정지 해제", "Halt lifts after 301 s"),
        not halted,
        expected="not halted",
        actual="halted" if halted else "not halted",
    )
    out.equal(t("해제 후 새 정상 토큰은 다시 커밋", "A fresh valid token commits again"), observed, "ALLOW")
    return out


RATE_LIMIT_CHECKS = (
    ("RL1_below", check_below_threshold),
    ("RL2_halt", check_threshold_halts),
    ("RL3_block", check_halt_blocks_valid),
    ("RL4_recover", check_halt_expires),
)


def check_rate_limit() -> Outcome:
    """L4-4 · hammering confirm trips the monitor; the halt blocks and later lifts."""

    out = Outcome()
    for _name, function in RATE_LIMIT_CHECKS:
        out.extend(function())
    out.metric(
        t("규칙 M1", "Rule M1"),
        f"{RULES.denial_threshold} denials / {RULES.window_seconds}s → halt {RULES.halt_seconds}s",
    )
    return out
