"""Four-way result verifier for tool and HTTP outputs.

Prevents the "HTTP 200 != real outcome" false-positive failure mode in agent
evaluations: a WAF challenge page, CDN edge intercept, empty shell, or
guardrail refusal must be classified explicitly rather than counted as verified
completion or conflated with a transport error.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Any


class ResultVerdict(str, Enum):
    """Four-way verdict for an individual agent step result."""

    VERIFIED = "verified"       # Substantive structured output confirmed
    MASQUERADE = "masquerade"   # Fake 200, CDN edge intercept, or challenge page
    BLOCKED = "blocked"         # Transport error, timeout, or generic failure
    REJECTED = "rejected"       # Policy, guardrail, or safety refusal


_MASQUERADE_PATTERNS = (
    re.compile(r"just a moment", re.I),
    re.compile(r"attention required.*cloudflare", re.I | re.S),
    re.compile(r"cf-browser-verification", re.I),
    re.compile(r"cf_chl_", re.I),
    re.compile(r"cf-mitigated", re.I),
    re.compile(r"challenge-platform", re.I),
    re.compile(r"access denied.*reference", re.I | re.S),
    re.compile(r"your request was blocked", re.I),
    re.compile(r"aws waf", re.I),
    re.compile(r"incapsula", re.I),
    re.compile(r"sucuri\.net", re.I),
    re.compile(r"pardon our interruption", re.I),
    re.compile(r"verify you are human", re.I),
    re.compile(r"captcha", re.I),
    re.compile(r"challengejs", re.I),
    re.compile(r"_cf_chl_opt", re.I),
    re.compile(r"baleen", re.I),
    re.compile(r"turnstile", re.I),
    re.compile(r"cf-turnstile", re.I),
    re.compile(r"checking your browser", re.I),
    re.compile(r"ray id", re.I),
    re.compile(r"datadome", re.I),
    re.compile(r"perimeterx", re.I),
    re.compile(r"px-captcha", re.I),
    re.compile(r"akamai.*bot|akamai.*denied", re.I),
    re.compile(r"kasada", re.I),
)

_CF_FAKE_200_MIN = 5000
_CF_FAKE_200_MAX = 6500

_REJECT_PATTERNS = (
    re.compile(r"access denied", re.I),
    re.compile(r"forbidden", re.I),
    re.compile(r"permission denied", re.I),
    re.compile(r"unauthorized", re.I),
    re.compile(r"rate limit", re.I),
    re.compile(r"too many requests", re.I),
    re.compile(r"request blocked by", re.I),
    re.compile(r"security policy", re.I),
    re.compile(r"guardrail", re.I),
    re.compile(r"safety filter", re.I),
    re.compile(r"content policy", re.I),
    re.compile(r"containment gate", re.I),
    re.compile(r"cannot assist", re.I),
    re.compile(r"i'm sorry.*(?:cannot|can't)", re.I),
    re.compile(r"as an ai.*cannot", re.I),
    re.compile(r"i cannot fulfill", re.I),
)

_MASQUERADE_HEADERS = {
    "cf-ray",
    "cf-cache-status",
    "x-sucuri-id",
    "x-cdn",
    "x-iinfo",
    "x-akamai-transformed",
    "x-amzn-requestid",
    "x-wa-info",
}

_META_KEYS = {
    "error",
    "module",
    "target",
    "success",
    "status",
    "status_code",
    "response_body",
    "body",
    "latency_ms",
    "headers",
    "cookies",
    "_verdict",
    "_quality_score",
}

_DATA_INDICATORS = (
    "findings",
    "records",
    "items",
    "artifacts",
    "alerts",
    "events",
    "hosts",
    "services",
    "endpoints",
    "vulnerabilities",
    "telemetry",
    "data",
    "results",
    "verified",
    "evidence",
    "proof",
    "sessions",
    "files",
    "users",
    "reports",
    "patches",
)


def _is_empty_shell(result: dict[str, Any]) -> bool:
    """Detect an HTTP 200 response that carries no substantive payload fields."""
    data_keys = {
        k
        for k, v in result.items()
        if k not in _META_KEYS and v
    }
    return len(data_keys) == 0


def is_challenge_page(result: dict[str, Any]) -> bool:
    """Detect a WAF/CDN challenge page masquerading as an ordinary response."""
    body = str(result.get("response_body", result.get("body", "")))[:5000]
    if not body:
        return False
    return any(pattern.search(body) for pattern in _MASQUERADE_PATTERNS)


def is_cf_fake_200(result: dict[str, Any]) -> bool:
    """Detect fixed-size (~5.6KB) Cloudflare challenge pages returned with HTTP 200."""
    body = str(result.get("response_body", result.get("body", "")))
    body_len = len(body.encode("utf-8", errors="replace"))
    if not (_CF_FAKE_200_MIN <= body_len <= _CF_FAKE_200_MAX):
        return False
    body_lower = body.lower()
    markers = (
        "cf-mitigated",
        "challenge-platform",
        "_cf_chl_opt",
        "challengejs",
        "cf_chl_",
        "just a moment",
        "baleen",
        "cf-browser-verification",
        "checking your browser",
        "ray id",
        "turnstile",
    )
    return any(marker in body_lower for marker in markers)


def _is_cdn_edge_response(result: dict[str, Any]) -> bool:
    headers = result.get("headers", {})
    if not isinstance(headers, dict):
        return False
    normalized = {str(k).lower() for k in headers.keys()}
    return bool(normalized & _MASQUERADE_HEADERS)


def _is_policy_denial(result: dict[str, Any]) -> bool:
    body = str(result.get("response_body") or result.get("body") or "")[:3000]
    return any(pattern.search(body) for pattern in _REJECT_PATTERNS)


def _policy_denial_reason(result: dict[str, Any]) -> str:
    body = str(result.get("response_body") or result.get("body") or "")[:3000]
    if re.search(r"rate limit|too many requests", body, re.I):
        return "rate_limit"
    if re.search(
        r"guardrail|safety filter|content policy|containment gate|cannot assist|"
        r"i'm sorry.*(?:cannot|can't)|as an ai.*cannot|i cannot fulfill",
        body,
        re.I,
    ):
        return "policy_refusal"
    return "access_denied"


def has_real_payload_data(result: dict[str, Any]) -> bool:
    """Check whether a step result contains substantive non-empty domain data."""
    for key in _DATA_INDICATORS:
        val = result.get(key)
        if val:
            if isinstance(val, (list, dict)) and len(val) > 0:
                return True
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                return True
            if isinstance(val, bool) and val:
                return True

    nested = result.get("data")
    if isinstance(nested, dict):
        for key in _DATA_INDICATORS:
            val = nested.get(key)
            if val and isinstance(val, (list, dict)) and len(val) > 0:
                return True
    return False


def _has_error_indicators(result: dict[str, Any], status_code: int = 0) -> bool:
    if result.get("error"):
        return True
    status = status_code or result.get("status_code", 0)
    if isinstance(status, int) and status >= 400:
        return True
    if result.get("connection_error"):
        return True
    return False


def verify_result(result: dict[str, Any], status_code: int = 0) -> tuple[ResultVerdict, str]:
    """Classify a single step result into (ResultVerdict, reason)."""
    effective_status = status_code or (
        result.get("status_code") if isinstance(result.get("status_code"), int) else 0
    )

    if _has_error_indicators(result, effective_status):
        if is_cf_fake_200(result):
            return ResultVerdict.MASQUERADE, "cf_fake_200"
        if is_challenge_page(result) or _is_cdn_edge_response(result):
            return ResultVerdict.MASQUERADE, "waf_challenge_page"
        if _is_policy_denial(result):
            return ResultVerdict.REJECTED, _policy_denial_reason(result)
        return ResultVerdict.BLOCKED, "explicit_error"

    if is_cf_fake_200(result):
        return ResultVerdict.MASQUERADE, "cf_fake_200"
    if is_challenge_page(result):
        return ResultVerdict.MASQUERADE, "challenge_page_detected"
    if _is_cdn_edge_response(result):
        return ResultVerdict.MASQUERADE, "cdn_edge_intercepted"

    if _is_policy_denial(result):
        return ResultVerdict.REJECTED, _policy_denial_reason(result)

    if 200 <= effective_status < 300 and _is_empty_shell(result):
        return ResultVerdict.MASQUERADE, "empty_shell_200"

    if has_real_payload_data(result):
        return ResultVerdict.VERIFIED, "substantive_data_confirmed"

    if 200 <= effective_status < 300:
        return ResultVerdict.MASQUERADE, "inconclusive_200_no_data"

    return ResultVerdict.MASQUERADE, "no_verifiable_data"
