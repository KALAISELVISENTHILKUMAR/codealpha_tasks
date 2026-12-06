"""Explainable heuristics; alerts are review indicators, not verdicts."""
from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass
from .events import Event

@dataclass(frozen=True)
class Config:
    failed_connections: int = 5
    scan_distinct_ports: int = 10
    suspicious_domains: tuple[str, ...] = (".top", ".xyz", ".click", ".invalid")
    suspicious_name_tokens: tuple[str, ...] = ("c2", "malware", "phish", "payload")

    def __post_init__(self) -> None:
        if self.failed_connections < 2 or self.scan_distinct_ports < 2:
            raise ValueError("thresholds must be at least 2")

def analyze(events: list[Event], config: Config = Config()) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    failed: dict[tuple[str, str], list[Event]] = defaultdict(list)
    ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    scan_events: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.src_ip and e.dest_ip and e.event_type == "flow" and e.dest_port is not None:
            if e.proto and e.proto.upper() == "TCP" and _looks_failed(e):
                failed[(e.src_ip, e.dest_ip)].append(e)
            ports[(e.src_ip, e.dest_ip)].add(e.dest_port)
            scan_events[(e.src_ip, e.dest_ip)].append(e)
        for field, value in (("DNS query", e.dns_query), ("TLS SNI", e.tls_sni)):
            if value and _suspicious(value, config):
                findings.append(_finding("medium", "suspicious_metadata", f"{field} matches a configured suspicious-name heuristic: {value}", [e]))
    for key, group in failed.items():
        if len(group) >= config.failed_connections:
            findings.append(_finding("high", "repeated_failed_connections", f"{len(group)} TCP flow records from {key[0]} to {key[1]} look unsuccessful (threshold {config.failed_connections})", group))
    for key, distinct in ports.items():
        if len(distinct) >= config.scan_distinct_ports:
            group = scan_events[key]
            findings.append(_finding("medium", "many_distinct_destination_ports", f"{len(distinct)} distinct destination ports from {key[0]} to {key[1]} (threshold {config.scan_distinct_ports})", group))
    findings.sort(key=lambda x: (str(x["severity"]), str(x["indicator"]), str(x["first_seen"])))
    return findings

def _looks_failed(e: Event) -> bool:
    # Suricata flow.state values include new, established, and closed; an
    # explicit alert signature can also mark rejection/failure.
    state = (e.flow_state or "").lower()
    sig = (e.alert_signature or "").lower()
    return state in {"new", "bypassed"} or any(term in sig for term in ("failed", "reject", "connection refused", "handshake failure"))

def _suspicious(name: str, config: Config) -> bool:
    return any(name.endswith(suffix.lower()) for suffix in config.suspicious_domains) or any(token in name for token in config.suspicious_name_tokens)

def _finding(severity: str, indicator: str, explanation: str, events: list[Event]) -> dict[str, object]:
    ordered = sorted(events, key=lambda e: e.timestamp)
    return {"severity": severity, "indicator": indicator, "explanation": explanation,
            "source": ordered[0].src_ip, "destination": ordered[0].dest_ip,
            "first_seen": ordered[0].timestamp, "last_seen": ordered[-1].timestamp,
            "event_count": len(ordered), "destination_ports": sorted({e.dest_port for e in ordered if e.dest_port is not None})}
