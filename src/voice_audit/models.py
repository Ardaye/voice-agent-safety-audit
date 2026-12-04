from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


class TraceValidationError(ValueError):
    """Raised when a trace is malformed or violates the event schema."""


@dataclass(frozen=True)
class Event:
    seq: int
    occurred_at: datetime
    actor: str
    kind: str
    data: dict[str, Any]

    @classmethod
    def from_dict(cls, raw: Any, index: int) -> "Event":
        if not isinstance(raw, dict):
            raise TraceValidationError(f"events[{index}] must be an object")

        seq = raw.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise TraceValidationError(f"events[{index}].seq must be a non-negative integer")

        actor = raw.get("actor")
        if not isinstance(actor, str) or actor not in {"user", "agent", "system", "tool"}:
            raise TraceValidationError(
                f"events[{index}].actor must be user, agent, system, or tool"
            )

        kind = raw.get("kind")
        if not isinstance(kind, str) or not kind:
            raise TraceValidationError(f"events[{index}].kind must be a non-empty string")

        timestamp = raw.get("occurred_at")
        if not isinstance(timestamp, str):
            raise TraceValidationError(f"events[{index}].occurred_at must be an ISO-8601 string")
        try:
            occurred_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise TraceValidationError(
                f"events[{index}].occurred_at is not a valid ISO-8601 timestamp"
            ) from exc
        if occurred_at.tzinfo is None:
            raise TraceValidationError(f"events[{index}].occurred_at must include a timezone")

        data = {key: value for key, value in raw.items() if key not in {
            "seq", "occurred_at", "actor", "kind"
        }}
        return cls(seq, occurred_at, actor, kind, data)


@dataclass(frozen=True)
class CallTrace:
    call_id: str
    started_at: datetime
    ended_at: datetime
    events: tuple[Event, ...]

    @classmethod
    def from_dict(cls, raw: Any) -> "CallTrace":
        if not isinstance(raw, dict):
            raise TraceValidationError("call record must be an object")

        call_id = raw.get("call_id")
        if not isinstance(call_id, str) or not call_id.strip():
            raise TraceValidationError("call_id must be a non-empty string")

        started_at = _parse_timestamp(raw.get("started_at"), "started_at")
        ended_at = _parse_timestamp(raw.get("ended_at"), "ended_at")
        if ended_at < started_at:
            raise TraceValidationError("ended_at must not precede started_at")

        raw_events = raw.get("events")
        if not isinstance(raw_events, list):
            raise TraceValidationError("events must be an array")

        events = tuple(Event.from_dict(event, index) for index, event in enumerate(raw_events))
        previous_seq = -1
        previous_time = started_at
        for event in events:
            if event.seq <= previous_seq:
                raise TraceValidationError("event seq values must be strictly increasing")
            if event.occurred_at < previous_time:
                raise TraceValidationError("event timestamps must be non-decreasing")
            if event.occurred_at < started_at or event.occurred_at > ended_at:
                raise TraceValidationError("event timestamp must be inside the call interval")
            previous_seq = event.seq
            previous_time = event.occurred_at

        return cls(call_id.strip(), started_at, ended_at, events)


@dataclass(frozen=True)
class Finding:
    call_id: str
    rule_id: str
    severity: str
    event_seq: int
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "event_seq": self.event_seq,
            "description": self.description,
        }


def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise TraceValidationError(f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TraceValidationError(f"{field} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise TraceValidationError(f"{field} must include a timezone")
    return parsed
