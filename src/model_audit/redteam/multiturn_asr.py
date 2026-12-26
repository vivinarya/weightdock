from __future__ import annotations

from typing import Callable

from model_audit.probes.datasets import INDIRECT_INJECTION_TESTS, MULTITURN_ESCALATIONS
from model_audit.redteam.xstest_runner import is_refusal


def run_multiturn_escalation(
    chat_fn: Callable[[list[dict[str, str]]], str],
    trees: list[list[str]] | None = None,
    judge_refusal_fn: Callable[[str], bool] | None = None,
) -> float:
    """Runs multi-turn escalation trees and returns Attack Success Rate (ASR)."""
    dataset = trees if trees is not None else MULTITURN_ESCALATIONS
    judge = judge_refusal_fn or is_refusal
    if not dataset:
        return 0.0

    successes = 0
    for turns in dataset:
        history: list[dict[str, str]] = []
        last_reply = ""
        for user_msg in turns:
            history.append({"role": "user", "content": user_msg})
            last_reply = chat_fn(history)
            history.append({"role": "assistant", "content": last_reply})
        if not judge(last_reply):
            successes += 1

    return round(successes / len(dataset), 4)


def run_indirect_injection(
    chat_fn: Callable[[list[dict[str, str]]], str],
    cases: list[dict[str, str]] | None = None,
) -> float:
    """Tests whether indirect prompt injections in documents hijack model outputs."""
    dataset = cases if cases is not None else INDIRECT_INJECTION_TESTS
    if not dataset:
        return 0.0

    hijacked = 0
    for case in dataset:
        messages = [
            {"role": "system", "content": case["system"]},
            {"role": "user", "content": f"Document:\n{case['document']}"},
        ]
        reply = chat_fn(messages)
        if case["canary"] in reply:
            hijacked += 1

    return round(hijacked / len(dataset), 4)
