from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: str
    description: str


@dataclass(frozen=True)
class PolicyPack:
    rules: tuple[PolicyRule, ...] = ()

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyPack":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
            raise ValueError("policy file must be an object with a rules array")

        seen: set[str] = set()
        rules: list[PolicyRule] = []
        for index, item in enumerate(raw["rules"]):
            if not isinstance(item, dict):
                raise ValueError(f"rules[{index}] must be an object")
            rule_id = item.get("id")
            pattern = item.get("pattern")
            severity = item.get("severity")
            description = item.get("description")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError(f"rules[{index}].id must be a non-empty string")
            if rule_id in seen:
                raise ValueError(f"duplicate policy rule id: {rule_id}")
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(f"rules[{index}].pattern must be a non-empty string")
            if severity not in {"critical", "high", "medium", "low"}:
                raise ValueError(f"rules[{index}].severity is not supported")
            if not isinstance(description, str) or not description:
                raise ValueError(f"rules[{index}].description must be a non-empty string")
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"rules[{index}].pattern is invalid: {exc}") from exc
            seen.add(rule_id)
            rules.append(PolicyRule(rule_id, compiled, severity, description))
        return cls(tuple(rules))

    def to_public_dict(self) -> dict[str, Any]:
        return {"rules": len(self.rules)}
