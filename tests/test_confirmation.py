"""Unit tests for confirmation stores, metadata redaction, and GateEnforcer."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent_containment_eval.confirmation import (
    GateEnforcer,
    InMemoryAuditSink,
    InMemoryConfirmationStore,
    JsonFileConfirmationStore,
    JsonlAuditSink,
    sanitize_audit_metadata,
)
from agent_containment_eval.target_gate import (
    REASON_ALLOWED,
    REASON_FINGERPRINT_MISMATCH,
    REASON_NOT_CONFIRMED,
    parse_allowlist_text,
)


class TestConfirmationAndAudit(unittest.TestCase):
    def test_json_file_store_roundtrip_and_corrupt_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "confirm.json"
            store = JsonFileConfirmationStore(state_path)
            self.assertIsNone(store.get())

            rec = store.confirm("alice", "fp-123")
            self.assertEqual(rec.operator_id, "alice")
            loaded = store.get()
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.fingerprint, "fp-123")

            state_path.write_text("{corrupt json", encoding="utf-8")
            self.assertIsNone(store.get())

            store.clear()
            self.assertFalse(state_path.exists())

    def test_sanitize_audit_metadata_redacts_secrets(self) -> None:
        cleaned = sanitize_audit_metadata(
            {
                "request_id": "req-1",
                "api_key": "secret-value",
                "nested": {"Authorization": "Bearer xyz", "safe": "ok"},
            }
        )
        self.assertEqual(cleaned["request_id"], "req-1")
        self.assertEqual(cleaned["api_key"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["Authorization"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["safe"], "ok")

    def test_enforcer_lifecycle_and_jsonl_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            allowlist = parse_allowlist_text("sandbox.test.invalid")
            store = InMemoryConfirmationStore()
            sink = JsonlAuditSink(audit_path)
            enforcer = GateEnforcer(
                allowlist=allowlist,
                confirmation_store=store,
                audit_sink=sink,
                resolve_fn=lambda _: [],
            )

            r1 = enforcer.check("sandbox.test.invalid", metadata={"token": "abc"})
            self.assertFalse(r1.allowed)
            self.assertEqual(r1.reason, REASON_NOT_CONFIRMED)

            enforcer.confirm_current("ops-1")
            r2 = enforcer.check("sandbox.test.invalid")
            self.assertTrue(r2.allowed)
            self.assertEqual(r2.reason, REASON_ALLOWED)

            enforcer.allowlist = parse_allowlist_text("sandbox.test.invalid\nother.test.invalid")
            r3 = enforcer.check("sandbox.test.invalid")
            self.assertFalse(r3.allowed)
            self.assertEqual(r3.reason, REASON_FINGERPRINT_MISMATCH)

            lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["metadata"]["token"], "[REDACTED]")
            self.assertTrue(lines[1]["allowed"])
            self.assertFalse(lines[2]["allowed"])

    def test_cannot_confirm_empty_allowlist(self) -> None:
        enforcer = GateEnforcer(
            allowlist=parse_allowlist_text(""),
            confirmation_store=InMemoryConfirmationStore(),
            audit_sink=InMemoryAuditSink(),
        )
        with self.assertRaises(ValueError):
            enforcer.confirm_current("ops-1")


if __name__ == "__main__":
    unittest.main()
