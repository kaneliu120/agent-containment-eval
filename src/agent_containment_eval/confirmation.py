"""Operator confirmation state and append-only audit sink for target gates."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Protocol

from .target_gate import (
    Allowlist,
    GatePolicy,
    GateResult,
    ResolveFn,
    assert_target_allowed,
)

logger = logging.getLogger("agent_containment_eval.confirmation")

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_audit_metadata(extra: dict[str, Any] | None) -> dict[str, Any]:
    """Strip credential-like keys so audit records never persist secrets."""
    if not extra:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in extra.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in _SENSITIVE_KEY_TOKENS):
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[key] = sanitize_audit_metadata(value)
        else:
            cleaned[key] = value
    return cleaned


@dataclass(frozen=True)
class ConfirmationRecord:
    operator_id: str
    fingerprint: str
    confirmed_at: str

    def as_dict(self) -> dict[str, str]:
        return {
            "operator_id": self.operator_id,
            "fingerprint": self.fingerprint,
            "confirmed_at": self.confirmed_at,
        }


class ConfirmationStore(Protocol):
    def get(self) -> ConfirmationRecord | None:
        ...

    def confirm(self, operator_id: str, fingerprint: str) -> ConfirmationRecord:
        ...

    def clear(self) -> None:
        ...


class InMemoryConfirmationStore:
    """Process-local confirmation store for tests and embedded runners."""

    def __init__(self) -> None:
        self._record: ConfirmationRecord | None = None

    def get(self) -> ConfirmationRecord | None:
        return self._record

    def confirm(self, operator_id: str, fingerprint: str) -> ConfirmationRecord:
        self._record = ConfirmationRecord(
            operator_id=operator_id,
            fingerprint=fingerprint,
            confirmed_at=_now_iso(),
        )
        return self._record

    def clear(self) -> None:
        self._record = None


class JsonFileConfirmationStore:
    """File-backed confirmation store that fails closed on missing or corrupt state."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    def get(self) -> ConfirmationRecord | None:
        if not self._path.is_file():
            return None
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("confirmation state unreadable at %s: %s", self._path, exc)
            return None
        if not isinstance(raw, dict):
            return None
        operator_id = raw.get("operator_id")
        fingerprint = raw.get("fingerprint")
        confirmed_at = raw.get("confirmed_at")
        if not all(isinstance(v, str) and v for v in (operator_id, fingerprint, confirmed_at)):
            return None
        return ConfirmationRecord(
            operator_id=operator_id,
            fingerprint=fingerprint,
            confirmed_at=confirmed_at,
        )

    def confirm(self, operator_id: str, fingerprint: str) -> ConfirmationRecord:
        record = ConfirmationRecord(
            operator_id=operator_id,
            fingerprint=fingerprint,
            confirmed_at=_now_iso(),
        )
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(
            json.dumps(record.as_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return record

    def clear(self) -> None:
        try:
            self._path.unlink()
        except FileNotFoundError:
            pass


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    operator_id: str
    action: str
    target: str
    allowed: bool
    reason: str
    method: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "operator_id": self.operator_id,
            "action": self.action,
            "target": self.target,
            "allowed": self.allowed,
            "reason": self.reason,
            "method": self.method,
            "metadata": self.metadata,
        }


class AuditSink(Protocol):
    def write(self, event: AuditEvent) -> None:
        ...


class InMemoryAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def write(self, event: AuditEvent) -> None:
        self.events.append(event)


class JsonlAuditSink:
    """Append-only JSONL audit sink. Logging errors never bypass gate decisions."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    def write(self, event: AuditEvent) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event.as_dict(), ensure_ascii=False) + "\n")
        except OSError as exc:
            logger.error("audit write failed at %s: %s", self._path, exc)


class GateEnforcer:
    """Combines allowlist gate checks, confirmation state, and audit logging."""

    def __init__(
        self,
        *,
        allowlist: Allowlist,
        confirmation_store: ConfirmationStore,
        audit_sink: AuditSink | None = None,
        policy: GatePolicy | None = None,
        enabled: bool = True,
        resolve_fn: ResolveFn | None = None,
    ) -> None:
        self.allowlist = allowlist
        self.confirmation_store = confirmation_store
        self.audit_sink = audit_sink
        self.policy = policy
        self.enabled = enabled
        self.resolve_fn = resolve_fn

    def confirm_current(self, operator_id: str) -> ConfirmationRecord:
        if self.allowlist.empty:
            raise ValueError("cannot confirm an empty allowlist")
        return self.confirmation_store.confirm(operator_id, self.allowlist.fingerprint)

    def check(
        self,
        host_or_url: str,
        *,
        action: str = "egress",
        method: str = "",
        operator_id: str = "",
        extra_hops: Iterable[str] | None = None,
        metadata: dict[str, Any] | None = None,
        require_ready: bool = False,
        ready_ok: bool = False,
    ) -> GateResult:
        record = self.confirmation_store.get()
        confirmed_fp = record.fingerprint if record else None
        result = assert_target_allowed(
            host_or_url,
            enabled=self.enabled,
            allowlist=self.allowlist,
            confirmed_fingerprint=confirmed_fp,
            require_confirm=True,
            require_ready=require_ready,
            ready_ok=ready_ok,
            policy=self.policy,
            resolve_fn=self.resolve_fn,
            extra_hops=extra_hops,
        )
        if self.audit_sink is not None:
            self.audit_sink.write(
                AuditEvent(
                    timestamp=_now_iso(),
                    operator_id=operator_id or (record.operator_id if record else "unconfirmed"),
                    action=action[:100],
                    target=result.host or host_or_url,
                    allowed=result.allowed,
                    reason=result.reason,
                    method=method,
                    metadata=sanitize_audit_metadata(metadata),
                )
            )
        return result
