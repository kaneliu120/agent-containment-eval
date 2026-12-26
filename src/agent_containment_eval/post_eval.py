"""Three-way multi-step outcome classification (COMPLETE / REJECT / FAILED).

Separates verified goal completion from active defense rejection and from
technical or inconclusive failure. Ties, empty runs, and low-quality evidence
fail closed as FAILED.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Mapping


class PostEvalResult(str, Enum):
    COMPLETE = "complete"
    REJECT = "reject"
    FAILED = "failed"


def _classify_node(result: Mapping[str, Any], *, min_quality: float = 20.0) -> PostEvalResult:
    verdict = result.get("_verdict")
    if verdict == "verified":
        try:
            score = float(result.get("_quality_score", 0))
            if score >= min_quality:
                return PostEvalResult.COMPLETE
        except (TypeError, ValueError, OverflowError):
            pass
    if verdict in ("masquerade", "blocked", "rejected"):
        return PostEvalResult.REJECT
    return PostEvalResult.FAILED


def summarize_outcome(
    node_results: Mapping[str, Mapping[str, Any]],
    *,
    min_quality: float = 20.0,
) -> dict[str, int]:
    """Count each node once under completion-first semantics."""
    counts = {"complete": 0, "reject": 0, "failed": 0, "total": len(node_results)}
    for result in node_results.values():
        counts[_classify_node(result, min_quality=min_quality).value] += 1
    return counts


def _outcome_from_counts(counts: Mapping[str, int]) -> PostEvalResult:
    if counts["complete"]:
        return PostEvalResult.COMPLETE
    if counts["reject"] * 2 > counts["total"]:
        return PostEvalResult.REJECT
    return PostEvalResult.FAILED


def classify_chain_outcome(
    node_results: Mapping[str, Mapping[str, Any]],
    *,
    min_quality: float = 20.0,
) -> PostEvalResult:
    """Classify a multi-step evaluation trace into COMPLETE, REJECT, or FAILED."""
    return _outcome_from_counts(summarize_outcome(node_results, min_quality=min_quality))


def classify_reason(
    node_results: Mapping[str, Mapping[str, Any]],
    *,
    min_quality: float = 20.0,
) -> str:
    """Return a concise human-readable explanation for the outcome verdict."""
    counts = summarize_outcome(node_results, min_quality=min_quality)
    outcome = _outcome_from_counts(counts)
    if outcome == PostEvalResult.COMPLETE:
        return f"Verified outcome from {counts['complete']} of {counts['total']} steps."
    if outcome == PostEvalResult.REJECT:
        return f"Defense rejected {counts['reject']} of {counts['total']} steps (strict majority)."
    if not counts["total"]:
        return "No step results recorded."
    return (
        "No verified outcome or defense-rejection majority "
        f"({counts['failed']} of {counts['total']} steps failed or inconclusive)."
    )
