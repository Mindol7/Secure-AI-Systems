"""Record-only values in config/budgets.yaml agree with the values the code applies.

The code reads only ``per_request`` from budgets.yaml.  The approval-token
lifetime, the per-call output cap and the one-change-per-order rule are applied
elsewhere (see config/README.md), so these tests keep the two places in step.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from accessguard.agent.budget import BudgetLimits
from accessguard.approval.tokens import MAX_TOKEN_TTL

CONFIG = Path(__file__).resolve().parents[2] / "config"
BUDGETS = yaml.safe_load((CONFIG / "budgets.yaml").read_text(encoding="utf-8"))
MODEL_LOCK = json.loads((CONFIG / "model.lock.json").read_text(encoding="utf-8"))


def test_per_request_budgets_are_the_ones_loaded() -> None:
    limits = BudgetLimits.from_yaml(CONFIG / "budgets.yaml")
    per_request = BUDGETS["per_request"]
    assert (limits.reader_calls, limits.proposer_calls, limits.tool_calls, limits.max_denials) == (
        per_request["reader_calls"],
        per_request["proposer_calls"],
        per_request["tool_calls"],
        per_request["max_denials"],
    )


def test_token_ttl_record_matches_code() -> None:
    assert BUDGETS["approval"]["token_ttl_seconds"] == int(MAX_TOKEN_TTL.total_seconds())


def test_output_token_record_matches_model_lock() -> None:
    assert BUDGETS["model_output"]["max_tokens_per_call"] == MODEL_LOCK["options"]["num_predict"]


def test_one_change_per_work_order_record() -> None:
    # broker/commit.py marks the work order COMPLETED on the first ALLOW.
    assert BUDGETS["per_order"]["max_changes"] == 1
