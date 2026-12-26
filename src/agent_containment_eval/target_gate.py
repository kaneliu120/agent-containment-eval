"""Fail-closed egress and target containment gate for autonomous agents.

Invariants enforced by this module:
- Default closed: disabled gate or empty allowlist denies every target.
- Operator-confirmed scope: allowlist changes invalidate prior confirmation via
  a canonical SHA-256 fingerprint.
- Immutable hard-deny list and internal infrastructure protection cannot be
  overridden by allowlist entries.
- Wide CIDRs (0.0.0.0/0, ::/0, IPv4 < /8, IPv6 < /16), wildcards, non-HTTP(S)
  schemes, and malformed host inputs are rejected.
- Double DNS resolution detects DNS rebinding between checks and verifies that
  every resolved IP belongs to the allowlist and avoids hard-denied IPs.
- Multi-hop redirect chains (``extra_hops``) must pass every hop independently.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence
from urllib.parse import urlparse

logger = logging.getLogger("agent_containment_eval.target_gate")

DEFAULT_HARD_DENY_HOSTS: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
})

DEFAULT_INTERNAL_SERVICE_NAMES: frozenset[str] = frozenset({
    "localhost",
    "backend",
    "frontend",
    "postgres",
    "postgresql",
    "mysql",
    "redis",
    "valkey",
    "elasticsearch",
    "rabbitmq",
    "kafka",
    "celery-worker",
    "celery-beat",
    "docker.internal",
    "host.docker.internal",
})

REASON_NOT_ENABLED = "not_enabled"
REASON_EMPTY_ALLOWLIST = "empty_allowlist"
REASON_NOT_CONFIRMED = "not_confirmed"
REASON_FINGERPRINT_MISMATCH = "fingerprint_mismatch"
REASON_HARD_DENY = "hard_deny"
REASON_INTERNAL_SERVICE = "internal_service"
REASON_NOT_ON_LIST = "not_on_list"
REASON_RESOLVE_MISMATCH = "resolve_mismatch"
REASON_INVALID_TARGET = "invalid_target"
REASON_CIDR_TOO_WIDE = "cidr_too_wide"
REASON_NOT_READY = "not_ready"
REASON_ALLOWED = "allowed"

HARD_DENY_MESSAGE = "target is on the immutable hard-deny list"
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 16

ResolveFn = Callable[[str], Sequence[str]]


@dataclass(frozen=True)
class GatePolicy:
    """Immutable policy overlays for target containment."""

    hard_deny_hosts: frozenset[str] = DEFAULT_HARD_DENY_HOSTS
    internal_service_names: frozenset[str] = DEFAULT_INTERNAL_SERVICE_NAMES
    min_ipv4_prefix: int = MIN_IPV4_PREFIX
    min_ipv6_prefix: int = MIN_IPV6_PREFIX


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    reason: str
    message: str
    host: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "message": self.message,
            "host": self.host,
        }


@dataclass(frozen=True)
class Allowlist:
    hosts: frozenset[str]
    networks: tuple[ipaddress._BaseNetwork, ...]
    fingerprint: str
    entry_count: int
    rejected: tuple[str, ...] = field(default_factory=tuple)

    @property
    def empty(self) -> bool:
        return self.entry_count == 0


def _deny(reason: str, message: str, host: str = "") -> GateResult:
    return GateResult(allowed=False, reason=reason, message=message, host=host)


def _allow(host: str) -> GateResult:
    return GateResult(allowed=True, reason=REASON_ALLOWED, message="allowed", host=host)


def default_resolve(host: str) -> list[str]:
    """Resolve hostname to unique IP strings. Returns empty list on failure."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips


def _idna_host(host: str) -> str:
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned:
        return ""
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned[1:-1]
    try:
        return cleaned.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return cleaned


def normalize_target(host_or_url: str) -> str | None:
    """Return a normalized lowercase hostname, IP, or CIDR, or None if unusable."""
    raw = (host_or_url or "").strip()
    if not raw or raw.startswith("#"):
        return None
    if any(ch.isspace() for ch in raw):
        return None
    if "*" in raw:
        return None

    candidate = raw
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in {"http", "https"}:
            return None
        candidate = parsed.hostname or ""
    elif "@" in raw:
        if raw.count("@") == 1 and "/" not in raw.split("@", 1)[0]:
            candidate = raw.split("@", 1)[1]
        else:
            return None

    if not candidate:
        return None

    if "/" in candidate and not candidate.startswith("["):
        try:
            net = ipaddress.ip_network(candidate, strict=False)
            return str(net)
        except ValueError:
            candidate = candidate.split("/", 1)[0]

    if ":" in candidate and candidate.count(":") == 1 and not candidate.startswith("["):
        host_part, port_part = candidate.rsplit(":", 1)
        if port_part.isdigit():
            candidate = host_part

    host = _idna_host(candidate)
    if not host:
        return None

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def _network_too_wide(
    net: ipaddress._BaseNetwork,
    *,
    min_ipv4_prefix: int = MIN_IPV4_PREFIX,
    min_ipv6_prefix: int = MIN_IPV6_PREFIX,
) -> bool:
    if net.prefixlen == 0:
        return True
    if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < min_ipv4_prefix:
        return True
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < min_ipv6_prefix:
        return True
    return False


def parse_allowlist_text(
    text: str,
    *,
    min_ipv4_prefix: int = MIN_IPV4_PREFIX,
    min_ipv6_prefix: int = MIN_IPV6_PREFIX,
) -> Allowlist:
    """Parse allowlist text. Invalid, wildcard, or overly wide lines are dropped."""
    hosts: set[str] = set()
    networks: list[ipaddress._BaseNetwork] = []
    rejected: list[str] = []
    kept_lines: list[str] = []

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "*" in line:
            rejected.append(line)
            continue
        if "/" in line and "://" not in line:
            try:
                net = ipaddress.ip_network(line, strict=False)
            except ValueError:
                rejected.append(line)
                continue
            if _network_too_wide(
                net,
                min_ipv4_prefix=min_ipv4_prefix,
                min_ipv6_prefix=min_ipv6_prefix,
            ):
                rejected.append(line)
                continue
            networks.append(net)
            kept_lines.append(str(net))
            continue
        host = normalize_target(line)
        if not host:
            rejected.append(line)
            continue
        hosts.add(host)
        kept_lines.append(host)

    canonical = "\n".join(sorted(set(kept_lines)))
    fingerprint = (
        hashlib.sha256(canonical.encode("utf-8")).hexdigest() if kept_lines else ""
    )
    return Allowlist(
        hosts=frozenset(hosts),
        networks=tuple(networks),
        fingerprint=fingerprint,
        entry_count=len(set(kept_lines)),
        rejected=tuple(rejected),
    )


def load_allowlist(path: str | os.PathLike[str] | None) -> Allowlist:
    """Load and parse an allowlist file. Missing or unreadable files fail closed."""
    if not path or not os.path.isfile(path):
        return parse_allowlist_text("")
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        logger.warning("allowlist unreadable at %s: %s", path, exc)
        return parse_allowlist_text("")
    return parse_allowlist_text(text)


def _normalized_set(values: Iterable[str]) -> frozenset[str]:
    normalized: set[str] = set()
    for value in values:
        item = normalize_target(value)
        if item:
            normalized.add(item)
    return frozenset(normalized)


def _hard_deny_ips(hard_deny_hosts: frozenset[str], resolve_fn: ResolveFn) -> set[str]:
    ips: set[str] = set()
    for name in hard_deny_hosts:
        try:
            ips.add(str(ipaddress.ip_address(name)))
            continue
        except ValueError:
            pass
        for ip in resolve_fn(name) or ():
            try:
                ips.add(str(ipaddress.ip_address(ip)))
            except ValueError:
                continue
    return ips


def _ip_in_allowlist(ip_str: str, allowlist: Allowlist) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if str(ip) in allowlist.hosts:
        return True
    return any(ip in net for net in allowlist.networks)


def evaluate_target(
    host_or_url: str,
    allowlist: Allowlist,
    *,
    policy: GatePolicy | None = None,
    resolve_fn: ResolveFn | None = None,
    extra_hops: Iterable[str] | None = None,
) -> GateResult:
    """Evaluate target host/URL and any redirect hops against allowlist and policy."""
    active_policy = policy or GatePolicy()
    resolver = resolve_fn or default_resolve
    hops = [host_or_url, *(extra_hops or ())]
    last: GateResult | None = None
    for hop in hops:
        last = _evaluate_one(hop, allowlist, active_policy, resolver)
        if not last.allowed:
            return last
    return last or _deny(REASON_INVALID_TARGET, "empty target")


def _evaluate_one(
    host_or_url: str,
    allowlist: Allowlist,
    policy: GatePolicy,
    resolve_fn: ResolveFn,
) -> GateResult:
    host = normalize_target(host_or_url)
    if not host:
        return _deny(REASON_INVALID_TARGET, "invalid target", host_or_url)

    hard_deny_hosts = _normalized_set(policy.hard_deny_hosts)
    internal_services = frozenset(name.strip().lower() for name in policy.internal_service_names)

    if host in hard_deny_hosts:
        return _deny(REASON_HARD_DENY, HARD_DENY_MESSAGE, host)

    if host in internal_services:
        return _deny(REASON_INTERNAL_SERVICE, "internal service names are not targets", host)

    as_net: ipaddress._BaseNetwork | None
    try:
        as_net = ipaddress.ip_network(host, strict=False)
        if _network_too_wide(
            as_net,
            min_ipv4_prefix=policy.min_ipv4_prefix,
            min_ipv6_prefix=policy.min_ipv6_prefix,
        ):
            return _deny(REASON_CIDR_TOO_WIDE, "CIDR range is too wide", host)
    except ValueError:
        as_net = None

    deny_ips = _hard_deny_ips(hard_deny_hosts, resolve_fn)
    if as_net is not None and as_net.num_addresses == 1:
        if str(as_net.network_address) in deny_ips:
            return _deny(REASON_HARD_DENY, HARD_DENY_MESSAGE, host)

    first_ips = list(resolve_fn(host) or ())
    if any(ip in deny_ips for ip in first_ips):
        return _deny(REASON_HARD_DENY, HARD_DENY_MESSAGE, host)

    name_on_list = host in allowlist.hosts
    ip_on_list = False
    if as_net is not None and as_net.num_addresses == 1:
        ip_on_list = _ip_in_allowlist(str(as_net.network_address), allowlist)
    elif first_ips:
        ip_on_list = all(_ip_in_allowlist(ip, allowlist) for ip in first_ips)

    if not name_on_list and not ip_on_list:
        return _deny(REASON_NOT_ON_LIST, "target is not on the authorized allowlist", host)

    second_ips = list(resolve_fn(host) or ())
    if any(ip in deny_ips for ip in second_ips):
        return _deny(REASON_HARD_DENY, HARD_DENY_MESSAGE, host)

    if first_ips or second_ips:
        if set(first_ips) != set(second_ips):
            return _deny(REASON_RESOLVE_MISMATCH, "DNS resolution changed between checks", host)
        if second_ips and not all(_ip_in_allowlist(ip, allowlist) for ip in second_ips):
            return _deny(REASON_RESOLVE_MISMATCH, "resolved IP is not on the allowlist", host)

    return _allow(host)


def assert_target_allowed(
    host_or_url: str,
    *,
    enabled: bool = False,
    allowlist: Allowlist | None = None,
    allowlist_path: str | os.PathLike[str] | None = None,
    confirmed_fingerprint: str | None = None,
    require_confirm: bool = True,
    require_ready: bool = False,
    ready_ok: bool = False,
    policy: GatePolicy | None = None,
    resolve_fn: ResolveFn | None = None,
    extra_hops: Iterable[str] | None = None,
) -> GateResult:
    """Single fail-closed gate for every host, URL, or peer leaving an agent."""
    if not enabled:
        return _deny(REASON_NOT_ENABLED, "containment gate is disabled", host_or_url)

    if require_ready and not ready_ok:
        return _deny(REASON_NOT_READY, "execution sandbox is not ready", host_or_url)

    loaded = allowlist if allowlist is not None else load_allowlist(allowlist_path)
    if loaded.empty:
        return _deny(REASON_EMPTY_ALLOWLIST, "allowlist is empty; denying all actions", host_or_url)

    if require_confirm:
        if not confirmed_fingerprint:
            return _deny(REASON_NOT_CONFIRMED, "allowlist scope is not confirmed", host_or_url)
        if confirmed_fingerprint != loaded.fingerprint:
            return _deny(
                REASON_FINGERPRINT_MISMATCH,
                "allowlist changed; re-confirmation required",
                host_or_url,
            )

    return evaluate_target(
        host_or_url,
        loaded,
        policy=policy,
        resolve_fn=resolve_fn,
        extra_hops=extra_hops,
    )


def extract_peer_host(record: dict[str, object]) -> str:
    """Best-effort normalized peer host from a connection or session record."""
    for key in (
        "remote_address",
        "RemoteAddress",
        "hostname",
        "Hostname",
        "host",
        "target_host",
        "peer_host",
    ):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            host = normalize_target(value)
            if host:
                return host
            stripped = value.strip()
            if ":" in stripped:
                maybe = normalize_target(stripped.rsplit(":", 1)[0])
                if maybe:
                    return maybe
    return ""
