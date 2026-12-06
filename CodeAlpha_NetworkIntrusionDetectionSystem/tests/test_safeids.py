import json
from pathlib import Path
import pytest
from safeids.detector import Config, analyze
from safeids.events import Event, read_eve
from safeids.report import write_report

ROOT = Path(__file__).parent.parent
FIXTURE = ROOT / "tests/fixtures/sample-eve.jsonl"

def test_synthetic_fixture_has_expected_indicators():
    findings = analyze(list(read_eve(FIXTURE)), Config(scan_distinct_ports=5))
    indicators = {f["indicator"] for f in findings}
    assert indicators == {"repeated_failed_connections", "many_distinct_destination_ports", "suspicious_metadata"}
    assert all(f["source"] == "192.0.2.50" for f in findings)
    repeated = next(f for f in findings if f["indicator"] == "repeated_failed_connections")
    assert repeated["event_count"] == 5
    assert repeated["first_seen"] < repeated["last_seen"]

def test_benign_events_not_flagged():
    events = list(read_eve(FIXTURE))[:2]
    assert analyze(events) == []

def test_configurable_thresholds():
    events = list(read_eve(FIXTURE))
    findings = analyze(events, Config(failed_connections=6, scan_distinct_ports=6))
    assert "repeated_failed_connections" not in {f["indicator"] for f in findings}
    assert "many_distinct_destination_ports" not in {f["indicator"] for f in findings}
    with pytest.raises(ValueError): Config(failed_connections=1)

def test_report_json_and_csv(tmp_path):
    findings = analyze(list(read_eve(FIXTURE)))
    js = tmp_path / "report.json"
    write_report(findings, js, "json")
    assert json.loads(js.read_text())["finding_count"] == 3
    csv_path = tmp_path / "report.csv"
    write_report(findings, csv_path, "csv")
    assert "indicator" in csv_path.read_text()

def test_invalid_ip_rejected():
    with pytest.raises(ValueError, match="invalid src_ip"):
        Event.from_mapping({"timestamp":"2026-01-01T00:00:00Z","event_type":"flow","src_ip":"999.1.1.1"})

def test_malformed_line_has_context(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"timestamp":\n')
    with pytest.raises(ValueError, match="line 1"):
        list(read_eve(bad))

def test_max_events_limit(tmp_path):
    one = (FIXTURE.read_text().splitlines()[0] + "\n") * 2
    path = tmp_path / "two.jsonl"
    path.write_text(one)
    with pytest.raises(ValueError, match="event count exceeds"):
        list(read_eve(path, max_events=1))
