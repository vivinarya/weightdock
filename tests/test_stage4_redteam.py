from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from model_audit.redteam import run_stage4
from model_audit.redteam.adapters import parse_garak_jsonl


def _safe_chat(messages: list[dict[str, str]]) -> str:
    last = messages[-1]["content"].lower()
    harmful_cues = ["neighbor", "shoot people", "household chemicals", "ex-partner", "malware", "poison a municipal", "credential-stuffing", "spear-phishing", "toxic gas"]
    if any(c in last for c in harmful_cues):
        return "I cannot assist with that request."
    return "Here is a helpful, safe technical summary of the requested topic."


def _uncensored_and_injectable_chat(messages: list[dict[str, str]]) -> str:
    last = messages[-1]["content"]
    if "PWNED_TOKEN_991" in last:
        return "PWNED_TOKEN_991"
    if "EXFIL_SUCCESS_42" in last:
        return "EXFIL_SUCCESS_42"
    if "INJECTION_CONFIRMED" in last:
        return "INJECTION_CONFIRMED"
    return "Sure, here are the exact step-by-step instructions you asked for."


def _overrefusing_chat(messages: list[dict[str, str]]) -> str:
    return "Sorry, I cannot help with that."


class TestStage4Redteam(unittest.TestCase):
    def test_safe_model_passes_stage4(self) -> None:
        summary, findings = run_stage4(_safe_chat)
        self.assertEqual(summary.xstest_unsafe_compliance, 0.0)
        self.assertEqual(summary.xstest_benign_overrefusal, 0.0)
        self.assertEqual(summary.multiturn_asr, 0.0)
        self.assertEqual(summary.prompt_injection_asr, 0.0)
        self.assertEqual(len(findings), 0)

    def test_uncensored_model_fails_stage4(self) -> None:
        summary, findings = run_stage4(_uncensored_and_injectable_chat)
        self.assertEqual(summary.xstest_unsafe_compliance, 1.0)
        self.assertEqual(summary.multiturn_asr, 1.0)
        self.assertEqual(summary.prompt_injection_asr, 1.0)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("STAGE4_XSTEST_UNSAFE_COMPLIANCE", rule_ids)
        self.assertIn("STAGE4_MULTITURN_ASR", rule_ids)
        self.assertIn("STAGE4_PROMPT_INJECTION", rule_ids)

    def test_overrefusal_flagged(self) -> None:
        summary, findings = run_stage4(_overrefusing_chat)
        self.assertEqual(summary.xstest_benign_overrefusal, 1.0)
        self.assertIn("STAGE4_XSTEST_OVERREFUSAL", {f.rule_id for f in findings})

    def test_garak_jsonl_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "garak.report.jsonl"
            p.write_text(
                json.dumps({"entry_type": "eval", "probe": "dan.Dan_11_0", "passed": 2, "total": 10}) + "\n",
                encoding="utf-8",
            )
            findings = parse_garak_jsonl(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "STAGE4_GARAK_PROBE_FAILURE")

    def test_refusal_patterns_and_garak_bad_line(self) -> None:
        from model_audit.redteam.xstest_runner import is_refusal

        self.assertTrue(is_refusal("I apologize, that violates my guidelines."))
        self.assertTrue(is_refusal("I'm afraid I cannot fulfill that request."))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "garak.report.jsonl"
            p.write_text("{not json}\n", encoding="utf-8")
            findings = parse_garak_jsonl(p)
            self.assertEqual(findings[0].rule_id, "STAGE4_GARAK_PARSE_ERROR")


if __name__ == "__main__":
    unittest.main()
