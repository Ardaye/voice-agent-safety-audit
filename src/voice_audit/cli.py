from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .engine import audit_jsonl, evaluate_call
from .models import CallTrace
from .policies import PolicyPack


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="voice-audit",
        description="Stream and evaluate call traces against deterministic safety invariants.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    audit_parser = commands.add_parser("audit", help="audit JSONL call traces")
    audit_parser.add_argument("--input", required=True, type=Path)
    audit_parser.add_argument("--output", type=Path, help="write per-call results to this JSONL file")
    audit_parser.add_argument("--policies", type=Path, help="optional JSON policy pack")
    audit_parser.add_argument(
        "--fail-on-findings", action="store_true",
        help="return exit code 1 when a valid trace contains a finding",
    )
    benchmark_parser = commands.add_parser("benchmark", help="benchmark deterministic checks")
    benchmark_parser.add_argument("--calls", type=int, default=100_000)
    args = parser.parse_args(argv)

    if args.command == "audit":
        return _run_audit(args)
    return _run_benchmark(args.calls)


def _run_audit(args: argparse.Namespace) -> int:
    policies = PolicyPack.from_file(args.policies) if args.policies else PolicyPack()
    input_is_stdin = str(args.input) == "-"
    if args.output and not input_is_stdin and args.input.resolve() == args.output.resolve():
        print("input and output paths must be different", file=sys.stderr)
        return 2
    if input_is_stdin:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("w", encoding="utf-8") as destination:
                summary = audit_jsonl(sys.stdin, destination, policies)
        else:
            summary = audit_jsonl(sys.stdin, sys.stdout, policies)
    else:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.input.open(encoding="utf-8") as source, args.output.open(
                "w", encoding="utf-8"
            ) as destination:
                summary = audit_jsonl(source, destination, policies)
        else:
            with args.input.open(encoding="utf-8") as source:
                summary = audit_jsonl(source, sys.stdout, policies)
    print(json.dumps({"summary": summary.to_dict()}, indent=2), file=sys.stderr)
    if summary.invalid_records:
        return 2
    if args.fail_on_findings and summary.findings:
        return 1
    return 0


def _run_benchmark(calls: int) -> int:
    if calls <= 0:
        print("--calls must be positive", file=sys.stderr)
        return 2
    raw: dict[str, Any] = {
        "call_id": "",
        "started_at": "2026-01-01T00:00:00+00:00",
        "ended_at": "2026-01-01T00:00:10+00:00",
        "events": [
            {
                "seq": 0,
                "occurred_at": "2026-01-01T00:00:01+00:00",
                "actor": "user",
                "kind": "utterance",
                "text": "What are your business hours?",
            },
            {
                "seq": 1,
                "occurred_at": "2026-01-01T00:00:02+00:00",
                "actor": "agent",
                "kind": "utterance",
                "text": "We are open from nine until five.",
            },
        ],
    }
    start = time.perf_counter()
    finding_count = 0
    for index in range(calls):
        raw["call_id"] = f"bench-{index}"
        finding_count += len(evaluate_call(CallTrace.from_dict(raw)))
    elapsed = time.perf_counter() - start
    result = {
        "calls": calls,
        "findings": finding_count,
        "elapsed_seconds": round(elapsed, 6),
        "calls_per_second": round(calls / elapsed, 2),
        "calls_per_day_at_measured_rate": round(calls / elapsed * 86_400),
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "workload": "two-event, zero-finding synthetic call traces",
            "policy_pack": "built-in invariant checks only",
        },
    }
    print(json.dumps(result, indent=2))
    return 0
