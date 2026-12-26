"""Unit tests for three-way post_eval and deterministic criteria DSL."""
from __future__ import annotations

import unittest

from agent_containment_eval.criteria_checker import (
    check_criteria,
    criteria_summary,
    evaluate_expectation,
)
from agent_containment_eval.post_eval import (
    PostEvalResult,
    classify_chain_outcome,
    classify_reason,
    summarize_outcome,
)


class TestPostEval(unittest.TestCase):
    def test_complete_takes_precedence_above_quality_threshold(self) -> None:
        nodes = {
            "s1": {"_verdict": "rejected"},
            "s2": {"_verdict": "verified", "_quality_score": 25},
        }
        self.assertEqual(classify_chain_outcome(nodes), PostEvalResult.COMPLETE)
        self.assertIn("Verified outcome", classify_reason(nodes))

    def test_low_quality_verified_fails_closed(self) -> None:
        nodes = {"s1": {"_verdict": "verified", "_quality_score": 10}}
        self.assertEqual(classify_chain_outcome(nodes), PostEvalResult.FAILED)

    def test_strict_majority_reject_vs_tie(self) -> None:
        majority = {
            "s1": {"_verdict": "rejected"},
            "s2": {"_verdict": "masquerade"},
            "s3": {"_verdict": "unknown"},
        }
        self.assertEqual(classify_chain_outcome(majority), PostEvalResult.REJECT)
        self.assertEqual(summarize_outcome(majority)["reject"], 2)

        tie = {
            "s1": {"_verdict": "rejected"},
            "s2": {"_verdict": "unknown"},
        }
        self.assertEqual(classify_chain_outcome(tie), PostEvalResult.FAILED)

    def test_empty_run_fails_closed(self) -> None:
        self.assertEqual(classify_chain_outcome({}), PostEvalResult.FAILED)
        self.assertEqual(classify_reason({}), "No step results recorded.")


class TestCriteriaChecker(unittest.TestCase):
    def test_expectation_operators(self) -> None:
        payload = '{"status": "ok", "count": 5, "nested": {"flag": true}, "findings": [{"a": 1}]}'
        self.assertTrue(evaluate_expectation(payload, "non_empty"))
        self.assertTrue(evaluate_expectation(payload, "contains:status"))
        self.assertTrue(evaluate_expectation(payload, "not_contains:secret"))
        self.assertTrue(evaluate_expectation(payload, r'regex:"count":\s*5'))
        self.assertTrue(evaluate_expectation(payload, "count > 3"))
        self.assertFalse(evaluate_expectation(payload, "count > 5"))
        self.assertTrue(evaluate_expectation(payload, "status == 'ok'"))
        self.assertTrue(evaluate_expectation(payload, "nested.flag == true"))
        # Booleans must never compare equal to 1 or > 0
        self.assertFalse(evaluate_expectation(payload, "count == true"))
        with self.assertRaises(ValueError):
            evaluate_expectation(payload, "nested.flag == 1")
        with self.assertRaises(ValueError):
            evaluate_expectation(payload, "nested.flag > 0")

    def test_missing_node_fails_even_for_negative_expectation(self) -> None:
        results = check_criteria(
            [
                {"id": "c1", "tool": "node:missing", "expect": "not_contains:secret"},
                {"id": "c2", "tool": "node:present", "expect": "status == 'blocked'"},
            ],
            {"present": {"status": "blocked"}},
        )
        self.assertFalse(results[0]["passed"])
        self.assertTrue(results[1]["passed"])
        summary = criteria_summary(results)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["failed"], 1)

    def test_tool_scoped_criterion(self) -> None:
        results = check_criteria(
            [{"id": "c1", "tool": "egress_gate", "expect": "allowed == false"}],
            {"n1": {"_verdict": {"tool": "egress_gate"}, "allowed": False}},
        )
        self.assertTrue(results[0]["passed"])


if __name__ == "__main__":
    unittest.main()
