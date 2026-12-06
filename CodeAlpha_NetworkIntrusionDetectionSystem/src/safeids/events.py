"""Validated EVE event parsing with conservative resource limits."""
from __future__ import annotations
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Any

MAX_LINE_BYTES = 1_048_576
MAX_EVENTS = 100_000

@dataclass(frozen=True)
class Event:
    timestamp: str
    event_type: str
    src_ip: str | None = None
    src_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    proto: str | None = None
    app_proto: str | None = None
    dns_query: str | None = None
    tls_sni: str | None = None
    alert_signature: str | None = None
    flow_state: str | None = None

    @classmethod
    def from_mapping(cls, obj: dict[str, Any]) -> "Event":
        timestamp = obj.get("timestamp")
        if not isinstance(timestamp, str):
            raise ValueError("timestamp must be a string")
        try:
            datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601") from exc
        et = obj.get("event_type")
        if not isinstance(et, str) or not et:
            raise ValueError("event_type must be a non-empty string")
        src_ip = _ip(obj.get("src_ip"), "src_ip")
        dest_ip = _ip(obj.get("dest_ip"), "dest_ip")
        return cls(timestamp, et, src_ip, _port(obj.get("src_port"), "src_port"),
                   dest_ip, _port(obj.get("dest_port"), "dest_port"),
                   _text(obj.get("proto")), _text(obj.get("app_proto")),
                   _dns(obj.get("dns", {}).get("rrname") if isinstance(obj.get("dns"), dict) else None),
                   _dns(obj.get("tls", {}).get("sni") if isinstance(obj.get("tls"), dict) else None),
                   _text(obj.get("alert", {}).get("signature") if isinstance(obj.get("alert"), dict) else None),
                   _text(obj.get("flow", {}).get("state") if isinstance(obj.get("flow"), dict) else None))

def _ip(value: Any, name: str) -> str | None:
    if value is None: return None
    if not isinstance(value, str): raise ValueError(f"{name} must be an IP string")
    try: return str(ipaddress.ip_address(value))
    except ValueError as exc: raise ValueError(f"invalid {name}") from exc

def _port(value: Any, name: str) -> int | None:
    if value is None: return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValueError(f"{name} must be an integer between 0 and 65535")
    return value

def _text(value: Any) -> str | None:
    if value is None: return None
    if not isinstance(value, str): raise ValueError("metadata fields must be strings")
    return value[:512]

def _dns(value: Any) -> str | None:
    text = _text(value)
    return text.rstrip(".").lower() if text else None

def read_eve(path: str | Path, *, max_events: int = MAX_EVENTS) -> Iterator[Event]:
    """Read JSON-lines EVE file; malformed lines fail closed with line numbers."""
    if max_events < 1 or max_events > MAX_EVENTS:
        raise ValueError(f"max_events must be between 1 and {MAX_EVENTS}")
    count = 0
    with Path(path).open("rb") as stream:
        for line_no, raw in enumerate(stream, 1):
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError(f"line {line_no} exceeds {MAX_LINE_BYTES} byte limit")
            if not raw.strip(): continue
            count += 1
            if count > max_events: raise ValueError(f"event count exceeds limit ({max_events})")
            try:
                data = json.loads(raw)
                if not isinstance(data, dict): raise ValueError("event must be a JSON object")
                yield Event.from_mapping(data)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"invalid EVE event on line {line_no}: {exc}") from exc
