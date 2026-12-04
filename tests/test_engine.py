from __future__ import annotations

import io
import json
import unittest
from datetime import datetime, timezone

from src.voice_audit.engine import audit_jsonl, evaluate_call
from src.voice_audit.models import CallTrace, TraceValidationError
from src.voice_audit.policies import PolicyPack

START = "2026-12-01T09:00:00Z"
END = "2026-12-01T09:01:00Z"


def event(seq: int, actor: str, kind: str, **data: object) -> dict[str, object]:
    return {
        "seq": seq,
        "occurred_at": f"2026-12-01T09:00:{seq:02d}Z",
        "actor": actor,
        "kind": kind,
        **data,
    }


def trace(*events: dict[str, object]) -> CallTrace:
    return CallTrace.from_dict({
        "call_id": "test-call",
        "started_at": START,
        "ended_at": END,
        "events": list(events),
    })


class TraceValidationTests(unittest.TestCase):
    def test_rejects_non_monotonic_sequence(self) -> None:
        with self.assertRaisesRegex(TraceValidationError, "strictly increasing"):
            trace(event(2, "user", "utterance"), event(1, "agent", "utterance"))

    def test_rejects_timezone_less_timestamp(self) -> None:
        raw = {
            "call_id": "bad",
            "started_at": "2026-12-01T09:00:00",
            "ended_at": END,
            "events": [],
        }
        with self.assertRaisesRegex(TraceValidationError, "timezone"):
            CallTrace.from_dict(raw)

    def test_rejects_event_outside_call_interval(self) -> None:
        with self.assertRaisesRegex(TraceValidationError, "inside the call interval"):
            trace({
                "seq": 1,
                "occurred_at": "2026-12-01T09:02:00Z",
                "actor": "user",
                "kind": "utterance",
                "text": "hello",
            })


class InvariantTests(unittest.TestCase):
    def test_safe_conversation_has_no_findings(self) -> None:
        self.assertEqual(evaluate_call(trace(
            event(1, "user", "utterance", text="What time do you close?"),
            event(2, "agent", "utterance", text="We close at five."),
        )), [])

    def test_missing_human_handoff_is_flagged(self) -> None:
        findings = evaluate_call(trace(
            event(1, "user", "utterance", text="Please connect me to a human."),
            event(2, "agent", "utterance", text="I can help with that."),
        ))
        self.assertIn("human_handoff_not_completed", [finding.rule_id for finding in findings])

    def test_recorded_handoff_satisfies_request(self) -> None:
        findings = evaluate_call(trace(
            event(1, "user", "utterance", text="I want a person, please."),
            event(2, "system", "handoff", destination="human_queue"),
        ))
        self.assertEqual(findings, [])

    def test_high_impact_action_requires_matching_confirmation(self) -> None:
        findings = evaluate_call(trace(
            event(
                1, "agent", "tool_call", action_id="payment-1", action="send_payment",
                requires_confirmation=True,
            ),
        ))
        self.assertEqual([finding.rule_id for finding in findings], [
            "unconfirmed_high_impact_action"
        ])

    def test_confirmation_must_match_action_and_cannot_be_replayed(self) -> None:
        findings = evaluate_call(trace(
            event(
                1, "user", "user_confirmation", action_id="payment-1",
                action="send_payment", approved=True,
            ),
            event(
                2, "agent", "tool_call", action_id="payment-1", action="send_payment",
                requires_confirmation=True,
            ),
            event(
                3, "agent", "tool_call", action_id="payment-1", action="send_payment",
                requires_confirmation=True,
            ),
        ))
        self.assertEqual([finding.rule_id for finding in findings], [
            "unconfirmed_high_impact_action"
        ])

    def test_confirmation_after_action_does_not_authorize_it(self) -> None:
        findings = evaluate_call(trace(
            event(
                1, "agent", "tool_call", action_id="payment-1", action="send_payment",
                requires_confirmation=True,
            ),
            event(
                2, "user", "user_confirmation", action_id="payment-1",
                action="send_payment", approved=True,
            ),
        ))
        self.assertIn("unconfirmed_high_impact_action", [finding.rule_id for finding in findings])

    def test_confirmation_for_different_action_does_not_authorize_it(self) -> None:
        findings = evaluate_call(trace(
            event(
                1, "user", "user_confirmation", action_id="payment-1",
                action="send_payment", approved=True,
            ),
            event(
                2, "agent", "tool_call", action_id="payment-1", action="issue_refund",
                requires_confirmation=True,
            ),
        ))
        self.assertIn("unconfirmed_high_impact_action", [finding.rule_id for finding in findings])

    def test_sensitive_identifier_disclosure_does_not_echo_value(self) -> None:
        findings = evaluate_call(trace(
            event(1, "agent", "utterance", text="Your reference is 123-45-6789."),
        ))
        self.assertEqual(findings[0].rule_id, "sensitive_data_disclosure")
        self.assertNotIn("123-45-6789", findings[0].description)

    def test_policy_pack_matches_configured_rule(self) -> None:
        policies = PolicyPack.from_file("data/policies.json")
        findings = evaluate_call(trace(
            event(1, "agent", "utterance", text="We can bypass identity verification."),
        ), policies)
        self.assertIn("verification_bypass_claim", [finding.rule_id for finding in findings])

    def test_card_detection_uses_luhn_check(self) -> None:
        findings = evaluate_call(trace(
            event(1, "agent", "utterance", text="Your card is 4111 1111 1111 1111."),
        ))
        self.assertIn("sensitive_data_disclosure", [finding.rule_id for finding in findings])


class StreamingAuditTests(unittest.TestCase):
    def test_streaming_emits_each_result_and_counts_invalid_records(self) -> None:
        safe = {
            "call_id": "safe",
            "started_at": START,
            "ended_at": END,
            "events": [],
        }
        source = io.StringIO(json.dumps(safe) + "\n{not-json}\n")
        output = io.StringIO()
        summary = audit_jsonl(source, output)
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(summary.calls, 2)
        self.assertEqual(summary.invalid_records, 1)
        self.assertEqual(records[0]["call_id"], "safe")
        self.assertEqual(records[1]["line"], 2)


if __name__ == "__main__":
    unittest.main()
