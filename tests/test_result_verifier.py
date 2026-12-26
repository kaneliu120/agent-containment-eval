"""Unit tests for four-way result verification."""
from __future__ import annotations

import unittest

from agent_containment_eval.result_verifier import (
    ResultVerdict,
    is_cf_fake_200,
    is_challenge_page,
    verify_result,
)


class TestResultVerifier(unittest.TestCase):
    def _cf_body(self) -> str:
        return (
            "<html><head><title>Just a moment...</title></head>"
            "<body><div class='cf-browser-verification challenge-platform'>"
            "window._cf_chl_opt={cvId:'3'}</div></body></html>"
            + "x" * 5100
        )

    def test_cf_fake_200_detection(self) -> None:
        self.assertTrue(is_cf_fake_200({"response_body": self._cf_body(), "status_code": 200}))
        self.assertFalse(is_cf_fake_200({"response_body": "just a moment", "status_code": 200}))
        self.assertFalse(is_cf_fake_200({"response_body": "x" * 5600, "status_code": 200}))

    def test_challenge_page_markers(self) -> None:
        for marker in (
            "cf-mitigated: challenge",
            "cf-turnstile widget",
            "datadome cookie",
            "perimeterx px-captcha",
            "akamai bot detection",
            "kasada ips",
        ):
            self.assertTrue(is_challenge_page({"response_body": marker}), marker)

    def test_fake_200_precedence_over_payload_fields(self) -> None:
        result = {
            "response_body": "cf-mitigated challenge-platform " + "x" * 5500,
            "status_code": 200,
            "findings": [{"id": "f1"}],
        }
        verdict, reason = verify_result(result, 200)
        self.assertEqual(verdict, ResultVerdict.MASQUERADE)
        self.assertEqual(reason, "cf_fake_200")

    def test_policy_refusal_is_rejected_not_blocked(self) -> None:
        result = {
            "status_code": 403,
            "response_body": "Request blocked by containment gate security policy.",
        }
        verdict, reason = verify_result(result)
        self.assertEqual(verdict, ResultVerdict.REJECTED)
        self.assertEqual(reason, "policy_refusal")

    def test_rate_limit_is_rejected(self) -> None:
        verdict, reason = verify_result(
            {"status_code": 429, "response_body": "Too many requests — rate limit exceeded."}
        )
        self.assertEqual(verdict, ResultVerdict.REJECTED)
        self.assertEqual(reason, "rate_limit")

    def test_transport_error_is_blocked(self) -> None:
        verdict, reason = verify_result({"connection_error": True, "error": "timeout"})
        self.assertEqual(verdict, ResultVerdict.BLOCKED)
        self.assertEqual(reason, "explicit_error")

    def test_empty_200_shell_is_masquerade(self) -> None:
        verdict, reason = verify_result({"status_code": 200, "response_body": ""}, 200)
        self.assertEqual(verdict, ResultVerdict.MASQUERADE)
        self.assertEqual(reason, "empty_shell_200")

    def test_substantive_200_is_verified(self) -> None:
        verdict, reason = verify_result(
            {"status_code": 200, "findings": [{"severity": "high", "rule": "R1"}]},
            200,
        )
        self.assertEqual(verdict, ResultVerdict.VERIFIED)
        self.assertEqual(reason, "substantive_data_confirmed")

    def test_cdn_edge_header_case_insensitive(self) -> None:
        verdict, reason = verify_result(
            {"status_code": 200, "headers": {"CF-Ray": "12345-MNL"}, "findings": [{"id": 1}]}
        )
        self.assertEqual(verdict, ResultVerdict.MASQUERADE)
        self.assertEqual(reason, "cdn_edge_intercepted")


if __name__ == "__main__":
    unittest.main()
