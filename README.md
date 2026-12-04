# Voice Agent Safety Audit

A deterministic, streaming audit framework for autonomous voice-agent traces. It checks every call against trace-integrity requirements, completed human handoffs, explicit one-time confirmations for high-impact tool actions, sensitive-data disclosure in agent speech, and configurable organization policy rules.

## One-command run

From the repository root, with Python 3.13.3:

```powershell
python -m src.voice_audit audit --input data/sample.jsonl --policies data/policies.json
```

Results are emitted as one JSON object per input call on standard output; the aggregate summary is printed to standard error. Use `--output results.jsonl` to write the per-call results to a file, and `--fail-on-findings` for CI gating. Invalid JSONL/schema records are always reported and cause exit code 2. A valid run returns 1 for findings only when `--fail-on-findings` is selected.

For a continuous upstream JSONL stream, use `producer | python -m src.voice_audit audit --input - --policies data/policies.json`; the process evaluates records as they arrive and runs until the producer closes the stream.

Run the automated suite:

```powershell
python -m unittest discover -s tests -v
```

Benchmark the deterministic evaluator over 100,000 synthetic calls:

```powershell
python -m src.voice_audit benchmark --calls 100000
```

Reference measurement in this workspace: 100,000 two-event synthetic calls completed in 27.708916 seconds (3,608.95 calls/second; Python 3.13.3, Windows). This microbenchmark includes timestamp/schema parsing and invariant evaluation, but excludes JSONL disk I/O, external policy regexes, queueing, and production telemetry. Its daily-rate extrapolation is not an SLO or production capacity guarantee.

Build and run the sample container:

```powershell
docker build -t voice-agent-safety-audit .
docker run --rm voice-agent-safety-audit
```

## Input trace contract

Input is newline-delimited JSON: one call per line. Each record requires a unique-in-practice `call_id`, timezone-aware ISO-8601 `started_at` and `ended_at`, and an `events` array. Every event requires a strictly increasing integer `seq`, timezone-aware `occurred_at` within the call interval, `actor` (`user`, `agent`, `system`, or `tool`), and a `kind`. Additional event fields are policy-specific.

For high-impact actions, represent a confirmed user decision before the tool call as:

```json
{"seq":4,"occurred_at":"2026-12-01T09:00:04Z","actor":"user","kind":"user_confirmation","action_id":"refund-31","action":"issue_refund","approved":true}
```

The corresponding `agent` `tool_call` must carry the same `action_id` and `action`, with `requires_confirmation: true`. Confirmation is order-sensitive, exact-action matched, and consumable once. Record successful human transfer as a `handoff` event after the user's explicit request. Agent spoken text is represented by `utterance` events with a `text` field.

## Architecture and operational model

`CallTrace` validates each call; `evaluate_call` applies deterministic invariants; `audit_jsonl` streams records and emits results without retaining call history. Memory is bounded by the largest individual call plus a small counter set. Policy regexes are externalized in `data/policies.json`, validated on load, and can be versioned alongside results. No ML inference or external dependency is required to establish the deterministic invariants.

100,000 calls/day averages 1.16 calls/second. This single-process evaluator handles the average-rate workload through a JSONL stream; the benchmark reports the measured local rate rather than claiming a guaranteed production SLO. At 10x load, partition call records across stateless workers, buffer with a durable queue, and aggregate counters/findings by policy-pack version. Keep raw audio/transcripts in access-controlled storage; this tool receives only normalized audit events and does not persist sensitive excerpts in findings.

## Safety limits and operational controls

The checks are deliberately conservative and explainable. SSN-shaped values and Luhn-valid payment-card candidates spoken by the agent are flagged, but this is not a complete PII classifier. Escalation detection is phrase-based and can miss paraphrases or flag negated phrases; organization-specific language should be calibrated and versioned. Configurable policy regexes are not semantic moderation. Do not treat absence of a finding as proof of safety. For production, add reviewed speech-to-text confidence, independent policy classifiers, red-team datasets, false-positive/negative tracking, sampled human review, policy versioning, alerting, access controls, retention limits, and fail-closed handling for missing telemetry. This is an audit layer, not a call-interception or tool-authorization service; enforce action authorization at the agent/tool boundary too.

## Reproducibility

The application has no third-party Python runtime dependencies. `pyproject.toml` pins the supported interpreter to Python 3.13.3; `Dockerfile` uses the corresponding versioned slim base image. The benchmark workload is intentionally synthetic and should be rerun on target deployment hardware before capacity decisions.

## Project layout

```text
README.md
SUBMISSION.md
Dockerfile
pyproject.toml
src/voice_audit/
data/
tests/
```
