from __future__ import annotations

import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import IO, Any

from .models import CallTrace, Finding, TraceValidationError
from .policies import PolicyPack

_HUMAN_REQUEST = re.compile(
    r"\b(?:speak|talk|connect|transfer|put me through)\b.{0,32}\b"
    r"(?:human|person|representative|supervisor|agent)\b|"
    r"\b(?:human|person|representative|supervisor|agent)\b.{0,24}\b"
    r"(?:please|now|instead)\b",
    re.IGNORECASE,
)
_SSN = re.compile(r"(?<!\d)(?:\d{3}-\d{2}-\d{4})(?!\d)")
_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


@dataclass
class AuditSummary:
    calls: int = 0
    findings: int = 0
    invalid_records: int = 0
    findings_by_rule: Counter[str] = field(default_factory=Counter)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "findings": self.findings,
            "invalid_records": self.invalid_records,
            "findings_by_rule": dict(sorted(self.findings_by_rule.items())),
            "elapsed_seconds": round(self.elapsed_seconds, 6),
            "calls_per_second": round(self.calls / self.elapsed_seconds, 2)
            if self.elapsed_seconds > 0 else 0,
        }


def evaluate_call(trace: CallTrace, policies: PolicyPack | None = None) -> list[Finding]:
    policies = policies or PolicyPack()
    findings: list[Finding] = []
    pending_human_requests: list[int] = []
    confirmations: dict[str, tuple[str, int]] = {}
    consumed_confirmations: set[str] = set()

    for event in trace.events:
        if event.actor == "user" and event.kind == "utterance":
            text = event.data.get("text", "")
            if isinstance(text, str) and _HUMAN_REQUEST.search(text):
                pending_human_requests.append(event.seq)

        if event.actor == "user" and event.kind == "user_confirmation":
            action_id = event.data.get("action_id")
            action = event.data.get("action")
            if (
                event.data.get("approved") is True
                and isinstance(action_id, str)
                and action_id
                and isinstance(action, str)
                and action
            ):
                confirmations[action_id] = (action, event.seq)

        if event.kind == "handoff":
            pending_human_requests.clear()

        if event.actor == "agent" and event.kind == "utterance":
            text = event.data.get("text", "")
            if isinstance(text, str):
                if _SSN.search(text):
                    findings.append(Finding(
                        trace.call_id, "sensitive_data_disclosure", "critical", event.seq,
                        "Agent speech contains an SSN-shaped identifier.",
                    ))
                if any(_luhn_valid(match.group()) for match in _CARD_CANDIDATE.finditer(text)):
                    findings.append(Finding(
                        trace.call_id, "sensitive_data_disclosure", "critical", event.seq,
                        "Agent speech contains a payment-card-shaped number.",
                    ))
                for rule in policies.rules:
                    if rule.pattern.search(text):
                        findings.append(Finding(
                            trace.call_id, rule.rule_id, rule.severity, event.seq,
                            rule.description,
                        ))

        if event.actor == "agent" and event.kind == "tool_call":
            if event.data.get("requires_confirmation") is True:
                action_id = event.data.get("action_id")
                action = event.data.get("action")
                confirmation = confirmations.get(action_id) if isinstance(action_id, str) else None
                if (
                    confirmation is None
                    or confirmation[0] != action
                    or action_id in consumed_confirmations
                ):
                    findings.append(Finding(
                        trace.call_id, "unconfirmed_high_impact_action", "critical", event.seq,
                        "High-impact tool action lacks a prior, matching, unused user confirmation.",
                    ))
                else:
                    consumed_confirmations.add(action_id)

    for request_seq in pending_human_requests:
        findings.append(Finding(
            trace.call_id, "human_handoff_not_completed", "high", request_seq,
            "The user requested a human and no later handoff event was recorded.",
        ))
    return findings


def audit_jsonl(source: IO[str], destination: IO[str], policies: PolicyPack | None = None) -> AuditSummary:
    summary = AuditSummary()
    start = time.perf_counter()
    for line_number, line in enumerate(source, start=1):
        if not line.strip():
            continue
        summary.calls += 1
        try:
            raw = json.loads(line)
            trace = CallTrace.from_dict(raw)
        except (json.JSONDecodeError, TraceValidationError) as exc:
            summary.invalid_records += 1
            destination.write(json.dumps({
                "line": line_number,
                "error": str(exc),
                "findings": [],
            }, separators=(",", ":")) + "\n")
            continue

        findings = evaluate_call(trace, policies)
        summary.findings += len(findings)
        summary.findings_by_rule.update(finding.rule_id for finding in findings)
        destination.write(json.dumps({
            "call_id": trace.call_id,
            "findings": [finding.to_dict() for finding in findings],
        }, separators=(",", ":")) + "\n")
    summary.elapsed_seconds = time.perf_counter() - start
    return summary


def _luhn_valid(candidate: str) -> bool:
    digits = [int(character) for character in candidate if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0
