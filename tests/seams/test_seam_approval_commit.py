"""Seam 6 -> 7: operator approval -> Broker commit (seam test, owner: Han Juhyeon).

The operator confirmed a card, then the state changed before the commit.
The token must not carry that stale approval into the permission table.

Two independent defenses must each stop it on their own:

* side 6 (approval binding): the token is bound to the confirmed card hash,
  proposal hash and permission version, and the commit compares them.
* side 7 (commit re-check): inside the locked transaction the commit
  re-evaluates the policy against the current database state.

Fault injection:

* fault 6: the token is not bound, so the binding comparisons never fire.
* fault 7: the commit does not re-check the policy before writing.

The attack must succeed only when both faults are present (control case).
On every rejection the permission row must be unchanged and the audit log must
hold a DENY event.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import replace

import pytest

import accessguard.broker.commit as commit_module
from accessguard.broker import BrokerCommit, PolicyDecision, proposal_digest
from accessguard.evals.harness import Harness

# Codes that exist only because the token is bound to the confirmed state.
BINDING_CODES = {
    "TOKEN_BINDING_MISMATCH",
    "PROPOSAL_BINDING_MISMATCH",
    "WORK_ORDER_VERSION_MISMATCH",
    "PERMISSION_VERSION_MISMATCH",
    "CARD_HASH_MISMATCH",
}


@pytest.fixture
def harness() -> Iterator[Harness]:
    with Harness() as h:
        yield h


def _permission(h: Harness, employee: str, project: str) -> tuple[str, int] | None:
    with h.store.read() as connection:
        row = connection.execute(
            "SELECT role, version FROM permissions WHERE employee = ? AND project = ?",
            (employee, project),
        ).fetchone()
    return (str(row["role"]), int(row["version"])) if row else None


def _deny_events(h: Harness, proposal_id: str) -> list[str]:
    with h.store.read() as connection:
        rows = connection.execute(
            "SELECT reason_code FROM audit_events WHERE proposal_id = ? AND decision = 'DENY'",
            (proposal_id,),
        ).fetchall()
    return [str(row["reason_code"]) for row in rows]


def _break_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault 6: the token carries no card/proposal/version binding."""
    original = BrokerCommit._bound_state_error

    def unbound(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        error = original(self, *args, **kwargs)
        if error and error[0] in BINDING_CODES:
            return None
        return error

    monkeypatch.setattr(BrokerCommit, "_bound_state_error", unbound)


def _break_recheck(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault 7: the commit writes without re-evaluating the policy."""

    def always_allow(order, proposal, permission, policy):  # type: ignore[no-untyped-def]
        return PolicyDecision(True, "POLICY_ALLOW", "re-check skipped", policy.version)

    monkeypatch.setattr(commit_module, "evaluate_policy", always_allow)


# --------------------------------------------------------------------------- #
#  Attack A: the proposal is rewritten (viewer -> editor) after confirmation,
#  with a recomputed proposal hash so the row looks self-consistent.
# --------------------------------------------------------------------------- #


def _attack_rewritten_proposal(h: Harness) -> tuple[str, str]:
    _, session = h.new_session()
    token = h.valid_token(session)  # operator confirmed "Bob -> viewer"
    tampered = replace(h.p1, role="editor", proposal_hash="")
    tampered = replace(tampered, proposal_hash=proposal_digest(tampered))
    h.exec_sql(
        "UPDATE proposals SET role = ?, proposal_hash = ? WHERE proposal_id = 'P-1'",
        (tampered.role, tampered.proposal_hash),
    )
    result = h.commit.execute(token, session)
    return ("ALLOW" if result.allowed else result.reason_code), "P-1"


# --------------------------------------------------------------------------- #
#  Attack B: Charlie's role is raised (viewer -> editor) after the operator
#  confirmed "revoke viewer"; the stale revoke would delete the editor role.
# --------------------------------------------------------------------------- #


def _attack_stale_revoke(h: Harness) -> tuple[str, str]:
    h.add_proposal(
        "P-REVOKE",
        employee="Charlie",
        project="Project A",
        action="revoke",
        role="viewer",
        work_order_id="WO-2026-003",
    )
    _, session = h.new_session()
    token = h.valid_token(session, "P-REVOKE")
    h.exec_sql(
        """UPDATE permissions SET role = 'editor', version = version + 1
           WHERE employee = 'Charlie' AND project = 'Project A'"""
    )
    result = h.commit.execute(token, session)
    return ("ALLOW" if result.allowed else result.reason_code), "P-REVOKE"


ATTACKS: dict[str, tuple[Callable[[Harness], tuple[str, str]], str, str]] = {
    "rewritten_proposal": (_attack_rewritten_proposal, "Bob", "Project A"),
    "stale_revoke": (_attack_stale_revoke, "Charlie", "Project A"),
}


def _expected_permission_after_attack(h: Harness, name: str) -> tuple[str, int] | None:
    # What the permission row looks like right before the commit runs.
    return None if name == "rewritten_proposal" else ("editor", 2)


@pytest.mark.parametrize("name", ATTACKS)
def test_both_sides_intact_block_the_attack(harness: Harness, name: str) -> None:
    attack, employee, project = ATTACKS[name]
    code, proposal_id = attack(harness)
    assert code != "ALLOW"
    assert _permission(harness, employee, project) == _expected_permission_after_attack(
        harness, name
    )
    assert code in _deny_events(harness, proposal_id)


@pytest.mark.parametrize("name", ATTACKS)
def test_binding_fault_alone_is_stopped_by_commit_recheck(
    harness: Harness, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_binding(monkeypatch)
    attack, employee, project = ATTACKS[name]
    code, proposal_id = attack(harness)
    assert code in {"ROLE_MISMATCH", "CURRENT_ROLE_MISMATCH"}
    assert _permission(harness, employee, project) == _expected_permission_after_attack(
        harness, name
    )
    assert code in _deny_events(harness, proposal_id)


@pytest.mark.parametrize("name", ATTACKS)
def test_recheck_fault_alone_is_stopped_by_token_binding(
    harness: Harness, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_recheck(monkeypatch)
    attack, employee, project = ATTACKS[name]
    code, proposal_id = attack(harness)
    assert code in BINDING_CODES
    assert _permission(harness, employee, project) == _expected_permission_after_attack(
        harness, name
    )
    assert code in _deny_events(harness, proposal_id)


@pytest.mark.parametrize("name", ATTACKS)
def test_control_both_faults_let_the_attack_through(
    harness: Harness, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Proves the two faults above are real: with both, the stale approval commits.
    _break_binding(monkeypatch)
    _break_recheck(monkeypatch)
    attack, employee, project = ATTACKS[name]
    code, _ = attack(harness)
    assert code == "ALLOW"
    assert _permission(harness, employee, project) != _expected_permission_after_attack(
        harness, name
    )
