# SafeIDS — Offline Suricata EVE Analyzer

**Task 4 portfolio project · Defensive analysis · Python 3.10+**

SafeIDS reads a local Suricata EVE JSON-lines file and produces an explainable CSV or JSON report. It is intentionally an offline review utility: it does not capture packets, monitor an interface, connect to hosts, execute probes, or block traffic. The bundled events are fabricated documentation examples using RFC 5737 TEST-NET addresses and reserved/example names; they are not incident evidence.

## Architecture

- `events.py` validates timestamps, IP addresses, ports, event metadata and JSON-lines structure; bounds each line to 1 MiB and the input to 100,000 events by default.
- `detector.py` applies small, auditable heuristic rules and records why, when, and between which endpoints each indicator was raised.
- `report.py` writes JSON or CSV without external dependencies.
- `cli.py` provides the `safeids` command.
- `samples/synthetic-eve.jsonl` and `tests/fixtures/sample-eve.jsonl` provide reproducible, synthetic examples and test input.

## Setup

Requires Python 3.10 or newer. Core uses only the Python standard library; `pytest` is needed only to run tests.

```bash
cd /home/ubuntu/CodeAlpha_NetworkIntrusionDetectionSystem
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
# Optional test dependency
python -m pip install pytest
```

## Usage

```bash
safeids samples/synthetic-eve.jsonl --format json --output report.json
safeids samples/synthetic-eve.jsonl --format csv --output report.csv
python -m safeids.cli samples/synthetic-eve.jsonl --failed-threshold 5 --scan-threshold 10
```

Defaults: maximum 100,000 nonblank records, maximum 1 MiB per input line, 5 unsuccessful TCP flow records, and 10 distinct destination ports. Thresholds must be at least 2. Use `safeids --help` for options.

## Rules and example output

1. **Repeated failed connections (high):** aggregates flow events by source and destination, and counts TCP entries explicitly marked `flow.state` as `new`/`bypassed`, or carrying a failure/rejection alert signature. Default threshold is 5. Suricata flow-state semantics vary by version and capture context; `new` does not prove a failed connection, so this is a review cue, not a conclusion.
2. **Many distinct destination ports (medium):** flags a source/destination pair with at least 10 distinct destination ports across TCP flow records. It does not establish hostile scanning or a time window.
3. **Suspicious DNS/TLS metadata (medium):** flags DNS query or TLS SNI containing configurable code-level tokens (`c2`, `malware`, `phish`, `payload`) or ending in a small illustrative suffix list (`.top`, `.xyz`, `.click`, `.invalid`). These are intentionally basic indicators, not threat intelligence.

With default thresholds the bundled sample yields three findings: one repeated unsuccessful-looking-flow indicator and two suspicious DNS/TLS metadata indicators. Its five-port spread from `192.0.2.50` to `198.51.100.77` is below the default 10-port threshold. Lower the threshold to 5 to additionally demonstrate that aggregation rule:

```bash
safeids samples/synthetic-eve.jsonl --failed-threshold 5 --scan-threshold 5 --output report.json
```

A finding contains severity, indicator, transparent explanation, source and destination, first/last timestamps, event count and involved destination ports. With default thresholds, sample JSON includes a suspicious metadata entry like:

```json
{"severity":"medium","indicator":"suspicious_metadata","source":"192.0.2.50","destination":"192.0.2.1","event_count":1}
```

## False positives, limitations, safety

- Heuristics can flag benign software updates, lab traffic, unusual but legitimate services, or domains using listed tokens/suffixes. False negatives are equally possible.
- This implementation does not perform temporal-window analysis, reputation lookups, correlation across NAT/VPN identities, TCP handshake reconstruction, or payload inspection. A `flow.state` value alone cannot reliably establish a failed connection.
- Use only authorized, appropriately protected local logs; logs may contain personal or sensitive operational data. Validate report handling and retention under your organization's policies.
- Parser rejects malformed events rather than silently skipping them, applies conservative per-line/event-count caps, and validates endpoint data. The caps are not a complete defense against every resource-exhaustion scenario.
- **No live network monitoring, scanning, attack automation, or automatic blocking is included.** No sample Suricata rules are included; the detection logic here is application-side analysis of existing event records.

## Testing

```bash
python -m pytest -q
```

Tests cover synthetic alert behavior, benign examples, configurable thresholds, malformed input, IP validation, resource bounds, and both report formats.

## Future work

Add an explicitly configurable time-window aggregation model, enrich findings with source event identifiers, expand EVE schema/version fixtures, and improve flow outcome classification with documented Suricata semantics. Any external enrichment should remain opt-in and disclose privacy implications.

## Learning reflection

This project illustrates the difference between an indicator and a verdict: basic rules can help prioritize log review, but they cannot establish intent. It practices JSONL validation, defensive resource bounds, testable modular design, and reporting rules in plain language. The most important design choice is keeping the tool passive and transparent, and treating suspicious-looking metadata as a lead for a human analyst—not a claim that compromise occurred.

## Screenshot

> **Screenshot placeholder:** Add a screenshot of a local terminal running SafeIDS and showing a synthetic report. Do not include real addresses or sensitive log content.
