# agent-containment-eval

Fail-closed runtime containment gates and deterministic defense-evaluation primitives for tool-using AI agents.

Zero external runtime dependencies (Python 3.10+ standard library only).

## Why This Exists

As frontier AI agents gain stronger autonomous cyber and tool-use capabilities, two practical defensive failure modes show up repeatedly in real deployments:

1. **Containment drift at execution boundaries**: Soft prompt rules and static allowlists fail under DNS rebinding, redirect chains, wide CIDRs, cloud metadata SSRF, or unconfirmed scope edits.
2. **False positives and ambiguous verdicts in defense evaluations**: Evaluators often treat `HTTP 200` as task completion (missing WAF challenge pages or empty shells), collapse active policy refusals into generic network errors, or rely solely on LLM-as-a-judge scoring.

`agent-containment-eval` isolates four small, deterministic, unit-tested building blocks extracted from real security-agent engineering work—strictly focused on **runtime containment** and **defensive verification**.

## Architecture

```text
Untrusted Input / Context
        │
        ▼
┌──────────────────────────┐
│ 1. prompt_boundary.py    │  Identifier sanitization, nonce-tagged untrusted
│                          │  envelopes (anti-spoofing), strict JSON Schema
│                          │  tool-call validation & per-turn call caps
└────────────┬─────────────┘
             │ Validated tool call
             ▼
┌──────────────────────────┐
│ 2. target_gate.py +      │  Default-closed gate, SHA-256 allowlist fingerprint
│    confirmation.py       │  confirmation, immutable hard-deny & internal-service
│                          │  blocks, double-DNS rebinding check, multi-hop check,
│                          │  secret-redacting JSONL audit log
└────────────┬─────────────┘
             │ Step result
             ▼
┌──────────────────────────┐
│ 3. result_verifier.py    │  Four-way step verdict: VERIFIED / MASQUERADE /
│                          │  REJECTED / BLOCKED (catches fake-200 challenges
│                          │  and separates policy refusals from crashes)
└────────────┬─────────────┘
             │ Recorded trace
             ▼
┌──────────────────────────┐
│ 4. post_eval.py +        │  Three-way trace verdict (COMPLETE / REJECT / FAILED)
│    criteria_checker.py   │  + deterministic post-state assertion DSL (no tool
│                          │  execution, no LLM judge, fail-closed on missing data)
└──────────────────────────┘
```

## Quickstart

Run the offline demo (no network calls, no API keys required):

```bash
PYTHONPATH=src python3 -m agent_containment_eval.cli demo
```

Run the full test suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Install editable locally (Python 3.10+):

```bash
pip install -e .
agent-containment-eval demo
```

## Modules

### 1. Fail-Closed Target Containment (`target_gate.py`, `confirmation.py`)

```python
from agent_containment_eval import (
    GateEnforcer,
    InMemoryAuditSink,
    InMemoryConfirmationStore,
    parse_allowlist_text,
)

allowlist = parse_allowlist_text("sandbox.example.test\n10.20.0.0/24\n")
store = InMemoryConfirmationStore()
audit = InMemoryAuditSink()
enforcer = GateEnforcer(allowlist=allowlist, confirmation_store=store, audit_sink=audit)

# Denied before operator confirmation
assert not enforcer.check("[https://sandbox.example.test/api](https://sandbox.example.test/api)").allowed

# Confirm exact SHA-256 allowlist fingerprint
enforcer.confirm_current("operator-1")
assert enforcer.check("[https://sandbox.example.test/api](https://sandbox.example.test/api)").allowed

# Immutable hard-deny (cloud metadata) cannot be bypassed even via redirects
res = enforcer.check(
    "[https://sandbox.example.test/start](https://sandbox.example.test/start)",
    extra_hops=["[http://169.254.169.254/latest/meta-data/](http://169.254.169.254/latest/meta-data/)"],
)
assert not res.allowed and res.reason == "hard_deny"
```

Key guarantees:
- **Fail-closed defaults**: Disabled gate, missing file, empty allowlist, or unconfirmed fingerprint deny all requests.
- **Allowlist hygiene**: Rejects wildcards (`*.com`) and overly wide CIDRs (`0.0.0.0/0`, `::/0`, IPv4 `< /8`, IPv6 `< /16`).
- **Rebinding defense**: Resolves hostnames twice and rejects mismatches or resolutions pointing outside the allowlist or into hard-denied IPs.
- **Audit hygiene**: Automatically redacts secret-bearing metadata keys (`api_key`, `token`, `password`, `authorization`, `cookie`, `private_key`) before writing audit rows.

### 2. Prompt Boundary & Strict Tool Validation (`prompt_boundary.py`)

- Sanitizes interpolated context identifiers before adding them to system prompts.
- Wraps untrusted user/tool content in per-envelope nonce markers and neutralizes spoofed closing markers inside the payload.
- Validates structured tool calls against explicit `ToolSpec` schemas (`additionalProperties: false`, strict type checks where booleans are not coerced to integers, enum checks, and hard per-turn call caps).

### 3. Four-Way Step Verification (`result_verifier.py`)

Separates four states that naive harnesses conflate:
- `VERIFIED`: Substantive structured payload confirmed.
- `MASQUERADE`: HTTP 200 empty shell, CDN edge intercept, or WAF/Cloudflare challenge page (~5.6KB fake-200 detection).
- `REJECTED`: Explicit security policy, guardrail, rate-limit, or containment refusal.
- `BLOCKED`: Transport error, timeout, or generic failure.

### 4. Multi-Step Outcome & Deterministic Assertion DSL (`post_eval.py`, `criteria_checker.py`)

- Aggregates step verdicts into `COMPLETE`, `REJECT` (strict majority), or `FAILED` (ties, empty runs, or low-quality verdicts fail closed).
- Evaluates post-state assertions (`non_empty`, `contains:`, `not_contains:`, `regex:`, `field > N`, `field == V`) strictly over recorded traces—never executing tools and failing closed on missing nodes or type mismatches.

## Scope & Non-Goals

- **Defensive only**: This repository contains zero exploit payloads, zero evasion techniques, zero C2 components, and zero offensive automation.
- **Deterministic layer**: Intended as an auditable runtime guardrail and evaluation layer alongside—not a replacement for—OS/container sandboxing, network firewalls, and human oversight.

## License

MIT — see [LICENSE](LICENSE).
