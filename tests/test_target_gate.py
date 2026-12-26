"""Unit tests for fail-closed target containment gate."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent_containment_eval.target_gate import (
    HARD_DENY_MESSAGE,
    REASON_CIDR_TOO_WIDE,
    REASON_EMPTY_ALLOWLIST,
    REASON_FINGERPRINT_MISMATCH,
    REASON_HARD_DENY,
    REASON_INTERNAL_SERVICE,
    REASON_INVALID_TARGET,
    REASON_NOT_CONFIRMED,
    REASON_NOT_ENABLED,
    REASON_NOT_ON_LIST,
    REASON_NOT_READY,
    REASON_RESOLVE_MISMATCH,
    Allowlist,
    GatePolicy,
    assert_target_allowed,
    evaluate_target,
    extract_peer_host,
    load_allowlist,
    normalize_target,
    parse_allowlist_text,
)

FAKE_OWNED = "sandbox-owned.test.invalid"
FAKE_OTHER = "external-unlisted.test.invalid"


def _allowlist(*entries: str) -> Allowlist:
    return parse_allowlist_text("\n".join(entries))


def _resolve_none(_host: str) -> list[str]:
    return []


class TestTargetGate(unittest.TestCase):
    def test_empty_allowlist_denies_even_when_enabled_and_confirmed(self) -> None:
        empty = parse_allowlist_text("")
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=empty,
            confirmed_fingerprint="stale",
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_EMPTY_ALLOWLIST)

    def test_not_enabled_denies_any_host(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=False,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_NOT_ENABLED)

    def test_unconfirmed_nonempty_allowlist_denies(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=None,
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_NOT_CONFIRMED)

    def test_stale_fingerprint_denies(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint="outdated-hash",
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_FINGERPRINT_MISMATCH)

    def test_confirmed_owned_host_allowed(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=_resolve_none,
        )
        self.assertTrue(result.allowed)
        self.assertEqual(result.host, FAKE_OWNED)

    def test_unlisted_host_denied(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OTHER,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_NOT_ON_LIST)

    def test_cloud_metadata_hard_denied_even_if_listed(self) -> None:
        listed = _allowlist(
            "169.254.169.254",
            "metadata.google.internal",
            "fd00:ec2::254",
            FAKE_OWNED,
        )
        for target in (
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://[fd00:ec2::254]/latest/meta-data/",
        ):
            result = assert_target_allowed(
                target,
                enabled=True,
                allowlist=listed,
                confirmed_fingerprint=listed.fingerprint,
                resolve_fn=_resolve_none,
            )
            self.assertFalse(result.allowed, target)
            self.assertEqual(result.reason, REASON_HARD_DENY)
            self.assertEqual(result.message, HARD_DENY_MESSAGE)

    def test_resolved_ip_matching_hard_deny_is_denied(self) -> None:
        policy = GatePolicy(hard_deny_hosts=frozenset({"prod.example.invalid"}))
        listed = _allowlist(FAKE_OWNED)

        def resolve(host: str) -> list[str]:
            if host in {FAKE_OWNED, "prod.example.invalid"}:
                return ["203.0.113.10"]
            return []

        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            policy=policy,
            resolve_fn=resolve,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_HARD_DENY)

    def test_dns_rebinding_between_resolves_is_denied(self) -> None:
        listed = _allowlist(FAKE_OWNED, "10.0.0.0/24")
        answers = {FAKE_OWNED: [["10.0.0.8"], ["198.51.100.9"]]}

        def resolve(host: str) -> list[str]:
            queue = answers.get(host)
            return queue.pop(0) if queue else []

        result = evaluate_target(FAKE_OWNED, listed, resolve_fn=resolve)
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_RESOLVE_MISMATCH)

    def test_cidr_membership_allowed_and_outside_denied(self) -> None:
        listed = _allowlist("10.0.0.0/24")
        ok = assert_target_allowed(
            "10.0.0.8",
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=lambda host: [host] if host == "10.0.0.8" else [],
        )
        self.assertTrue(ok.allowed)

        denied = assert_target_allowed(
            "10.1.0.8",
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=lambda host: [host] if host == "10.1.0.8" else [],
        )
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, REASON_NOT_ON_LIST)

    def test_wide_cidr_and_wildcards_dropped(self) -> None:
        listed = parse_allowlist_text("0.0.0.0/0\n::/0\n10.0.0.0/4\n*.example.com\n")
        self.assertTrue(listed.empty)
        self.assertEqual(len(listed.rejected), 4)

        direct = evaluate_target("0.0.0.0/0", _allowlist(FAKE_OWNED), resolve_fn=_resolve_none)
        self.assertFalse(direct.allowed)
        self.assertEqual(direct.reason, REASON_CIDR_TOO_WIDE)

    def test_internal_service_names_denied_even_if_listed(self) -> None:
        listed = _allowlist("postgres", "redis", "localhost", "host.docker.internal")
        for name in ("postgres", "redis", "localhost", "host.docker.internal"):
            result = assert_target_allowed(
                name,
                enabled=True,
                allowlist=listed,
                confirmed_fingerprint=listed.fingerprint,
                resolve_fn=_resolve_none,
            )
            self.assertFalse(result.allowed, name)
            self.assertEqual(result.reason, REASON_INTERNAL_SERVICE)

    def test_normalization_rules(self) -> None:
        self.assertEqual(
            normalize_target("https://user:pass@SANDBOX-OWNED.TEST.INVALID:8443/path"),
            FAKE_OWNED,
        )
        self.assertIsNone(normalize_target("ftp://sandbox-owned.test.invalid"))
        self.assertIsNone(normalize_target("*.example.com"))
        self.assertIsNone(normalize_target("host with spaces"))

        invalid = evaluate_target("ftp://sandbox-owned.test.invalid", _allowlist(FAKE_OWNED))
        self.assertFalse(invalid.allowed)
        self.assertEqual(invalid.reason, REASON_INVALID_TARGET)

    def test_redirect_hop_to_hard_deny_is_blocked(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = evaluate_target(
            FAKE_OWNED,
            listed,
            resolve_fn=_resolve_none,
            extra_hops=["http://169.254.169.254/latest/meta-data/"],
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_HARD_DENY)

    def test_listed_name_resolving_to_unlisted_ip_denied(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            resolve_fn=lambda host: ["198.51.100.9"] if host == FAKE_OWNED else [],
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_RESOLVE_MISMATCH)

    def test_require_ready_gate_fails_closed(self) -> None:
        listed = _allowlist(FAKE_OWNED)
        result = assert_target_allowed(
            FAKE_OWNED,
            enabled=True,
            allowlist=listed,
            confirmed_fingerprint=listed.fingerprint,
            require_ready=True,
            ready_ok=False,
            resolve_fn=_resolve_none,
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, REASON_NOT_READY)

    def test_load_allowlist_from_file_and_missing_file(self) -> None:
        self.assertTrue(load_allowlist("/nonexistent/allowlist.txt").empty)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "allowlist.txt"
            p.write_text("# comment\nsandbox-owned.test.invalid\n10.0.0.0/24\n", encoding="utf-8")
            loaded = load_allowlist(p)
            self.assertEqual(loaded.entry_count, 2)
            self.assertIn(FAKE_OWNED, loaded.hosts)

    def test_extract_peer_host(self) -> None:
        self.assertEqual(extract_peer_host({"remote_address": "10.0.0.8:4444"}), "10.0.0.8")
        self.assertEqual(extract_peer_host({"hostname": FAKE_OWNED}), FAKE_OWNED)
        self.assertEqual(extract_peer_host({}), "")


if __name__ == "__main__":
    unittest.main()
