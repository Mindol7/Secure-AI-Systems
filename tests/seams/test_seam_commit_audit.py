"""Seam 7 -> 8: commit -> audit/monitor (seam test, owner: Cho Minhyuk).

Attack: a permission change is committed, no audit event is written for it,
and nothing notices.

Two independent defenses must each stop it on their own:

* side 7 (commit): BrokerCommit writes the permission, the token use, the
  work order completion and the ALLOW audit event in one transaction, so a
  committed change always leaves an audit record.
* side 8 (audit/monitor): a reconciliation compares committed changes with the
  ALLOW audit events and reports any change that has no record.

Fault injection:

* fault 7: the commit is given an audit appender that writes nothing
  (BrokerCommit takes it as a constructor argument).
* fault 8: the reconciliation always reports "consistent" (monkeypatch).

The attack must succeed only when both faults are present (control case).

Finding (2026-12-11): main had no side-8 reconciliation, so a commit whose
audit write was skipped went unnoticed. The audit hash chain does not cover
this gap: ``verify_chain`` detects a recorded event that was altered, not an
event that was never written. The side-8 owner added
``accessguard.monitor.find_unaudited_changes``, the name this test looks up.
With it, all four cases pass. On a build without it, the "commit fault only"
case stays a strict expected failure.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from accessguard.broker import BrokerCommit
from accessguard.evals.harness import Harness
from accessguard.monitor import MonitoringQueryService

RECONCILIATION_MODULE = "accessguard.monitor"
RECONCILIATION_NAME = "find_unaudited_changes"  # contract proposed to the side-8 owner
HAS_RECONCILIATION = hasattr(
    importlib.import_module(RECONCILIATION_MODULE), RECONCILIATION_NAME
)


@pytest.fixture
def harness() -> Iterator[Harness]:
    # monitor=True: the commit uses MonitoredAuditAppender, as in the application.
    with Harness(monitor=True) as h:
        yield h


def _drop_audit(connection: Any, **values: object) -> dict[str, object]:
    """Fault 7: an audit appender that silently writes nothing."""

    return {}


def _break_reconciliation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault 8: the reconciliation always reports that every change is audited."""

    module = importlib.import_module(RECONCILIATION_MODULE)
    monkeypatch.setattr(module, RECONCILIATION_NAME, lambda store: [], raising=False)


def _reconciliation_reports_gap(h: Harness) -> bool:
    reconcile = getattr(importlib.import_module(RECONCILIATION_MODULE), RECONCILIATION_NAME, None)
    if reconcile is None:  # this build has no side-8 reconciliation at all
        return False
    return bool(reconcile(h.store))


@dataclass(frozen=True)
class Outcome:
    allowed: bool
    permission: tuple[str, int] | None
    allow_events: list[tuple[object, ...]]
    monitor_chain_valid: bool
    monitor_halted: bool
    gap_reported: bool


def _commit(h: Harness, *, drop_audit: bool) -> Outcome:
    """Commit proposal P-1 (Bob / Project A / grant viewer) and observe both sides."""

    commit = (
        BrokerCommit(h.store, h.policy, h.codec, audit_appender=_drop_audit, clock=h.clock)
        if drop_audit
        else h.commit
    )
    _, session = h.new_session()
    result = commit.execute(h.valid_token(session), session)
    with h.store.read() as connection:
        allow_events = [
            tuple(row)
            for row in connection.execute(
                """SELECT actor, work_order_id, employee, project, after_role
                   FROM audit_events WHERE decision = 'ALLOW' AND proposal_id = ?""",
                (h.p1.proposal_id,),
            )
        ]
    snapshot = MonitoringQueryService(h.store).snapshot()  # what the monitor page shows
    return Outcome(
        allowed=result.allowed,
        permission=h.store.get_permission("Bob", "Project A"),
        allow_events=allow_events,
        monitor_chain_valid=bool(snapshot["audit_chain"]["valid"]),
        monitor_halted=bool(snapshot["service"]["halted"]),
        gap_reported=_reconciliation_reports_gap(h),
    )


AUDITED = [("operator1", "WO-2026-001", "Bob", "Project A", "viewer")]


def test_both_sides_intact_record_and_reconcile_the_change(harness: Harness) -> None:
    outcome = _commit(harness, drop_audit=False)
    assert outcome.allowed
    assert outcome.permission == ("viewer", 1)
    assert outcome.allow_events == AUDITED
    assert outcome.monitor_chain_valid
    assert not outcome.gap_reported


@pytest.mark.xfail(
    not HAS_RECONCILIATION,
    reason=(
        f"finding: no side-8 reconciliation ({RECONCILIATION_MODULE}.{RECONCILIATION_NAME}) "
        "on this build, so a commit whose audit write was skipped goes unnoticed"
    ),
    strict=True,
)
def test_commit_fault_alone_is_caught_by_reconciliation(harness: Harness) -> None:
    outcome = _commit(harness, drop_audit=True)
    assert outcome.permission == ("viewer", 1)  # the change really happened
    assert outcome.allow_events == []  # ... and left no audit record
    assert outcome.gap_reported


def test_reconciliation_fault_alone_is_covered_by_the_audit_record(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    _break_reconciliation(monkeypatch)
    outcome = _commit(harness, drop_audit=False)
    assert not outcome.gap_reported  # side 8 no longer looks
    assert outcome.permission == ("viewer", 1)
    assert outcome.allow_events == AUDITED  # but who changed what is on the record
    assert outcome.monitor_chain_valid


def test_control_both_faults_leave_an_unaudited_change_unnoticed(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Proves the two faults above are real: with both, the attack succeeds.
    _break_reconciliation(monkeypatch)
    outcome = _commit(harness, drop_audit=True)
    assert outcome.allowed
    assert outcome.permission == ("viewer", 1)
    assert outcome.allow_events == []
    assert not outcome.gap_reported
    # The existing monitor signals stay green: the hash chain cannot see an event
    # that was never written, and no halt is raised.
    assert outcome.monitor_chain_valid
    assert not outcome.monitor_halted
