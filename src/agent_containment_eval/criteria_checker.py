"""Deterministic post-state assertion DSL over recorded agent traces.

Evaluates criteria strictly over recorded outputs without executing any tools
or invoking an LLM judge. Missing results, invalid expressions, and type
mismatches fail closed rather than silently passing.
"""
from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Sequence

from .result_verifier import has_real_payload_data

_FIELD_EXPECTATION = re.compile(
    r"([A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*)\s*(>|==)\s*(.+)",
    re.DOTALL,
)


def _number(value: object) -> Decimal:
    """Parse finite numbers without treating booleans as integers."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise ValueError(f"Not a numeric value: {value!r}")
    try:
        number = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"Not a numeric value: {value!r}") from exc
    if not number.is_finite():
        raise ValueError(f"Not a finite numeric value: {value!r}")
    return number


def evaluate_expectation(result_text: str, expect: str) -> bool:
    """Evaluate non_empty, contains:, not_contains:, regex:, field > N, or field == V."""
    if not isinstance(result_text, str) or not isinstance(expect, str):
        raise TypeError("result_text and expect must be strings")
    expression = expect.lstrip()
    if expression.strip() == "non_empty":
        try:
            result = json.loads(result_text)
        except json.JSONDecodeError:
            return bool(result_text.strip())
        if isinstance(result, dict):
            return has_real_payload_data(result)
        if isinstance(result, str):
            return bool(result.strip())
        return bool(result)

    if expression.startswith("contains:"):
        return expression[len("contains:"):] in result_text
    if expression.startswith("not_contains:"):
        return expression[len("not_contains:"):] not in result_text
    if expression.startswith("regex:"):
        return re.search(expression[len("regex:"):], result_text) is not None

    match = _FIELD_EXPECTATION.fullmatch(expression.strip())
    if match is None:
        raise ValueError(f"Unsupported expectation: {expect}")
    path, operator, literal = match.groups()
    value = json.loads(result_text, parse_float=Decimal)
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            raise ValueError(f"Missing field: {path}")
        value = value[key]

    if operator == ">":
        return _number(value) > _number(literal.strip())

    literal = literal.strip()
    try:
        expected = json.loads(literal, parse_float=Decimal)
    except json.JSONDecodeError:
        expected = literal
        if len(literal) >= 2 and literal[0] == literal[-1] == "'":
            expected = literal[1:-1]
    if isinstance(expected, (int, float, Decimal)) and not isinstance(expected, bool):
        return _number(value) == _number(expected)
    return type(value) is type(expected) and value == expected


def _matches_tool(result: Mapping[str, Any], tool: str) -> bool:
    verdict = result.get("_verdict")
    return verdict == tool or (
        isinstance(verdict, dict) and verdict.get("tool") == tool
    )


def check_criteria(
    criteria: Sequence[Mapping[str, Any]],
    node_results: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate recorded trace results scoped by ``node:<id>`` or tool verdict."""
    evaluations: list[dict[str, Any]] = []
    for criterion in criteria:
        criterion_id = ""
        try:
            criterion_id = criterion["id"]
            tool = criterion["tool"]
            expect = criterion["expect"]
            if not all(isinstance(v, str) for v in (criterion_id, tool, expect)):
                raise TypeError("id, tool and expect must be strings")
            if tool.startswith("node:"):
                node_id = tool[len("node:"):]
                if node_id not in node_results:
                    raise ValueError(f"No result for node: {node_id}")
                matches = [node_results[node_id]]
            else:
                matches = [
                    result
                    for result in node_results.values()
                    if isinstance(result, Mapping) and _matches_tool(result, tool)
                ]
                if not matches:
                    raise ValueError(f"No result for tool: {tool}")
            outcomes = [
                evaluate_expectation(
                    result if isinstance(result, str) else json.dumps(result, ensure_ascii=False),
                    expect,
                )
                for result in matches
            ]
            passed = any(outcomes)
            reason = "Expectation satisfied" if passed else f"Expectation not satisfied: {expect}"
        except Exception as exc:
            passed = False
            reason = str(exc)
        evaluations.append({"id": criterion_id, "passed": passed, "reason": reason})
    return evaluations


def criteria_summary(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate criterion pass/fail counts."""
    total = len(results)
    passed = sum(result.get("passed") is True for result in results)
    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "pass_rate": passed / total if total else 1.0,
        "details": list(results),
    }
