"""Small, non-invasive packet decoding and presentation helpers."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any
import ipaddress
import string


@dataclass(frozen=True)
class PacketRecord:
    """Sanitized metadata extracted from one IPv4 packet."""
    source: str
    destination: str
    protocol: str
    source_port: int | None = None
    destination_port: int | None = None
    payload: bytes = b""


@dataclass
class CaptureSummary:
    """Human-readable packet rows and aggregate counters."""
    records: list[PacketRecord] = field(default_factory=list)
    protocols: Counter[str] = field(default_factory=Counter)
    endpoints: Counter[str] = field(default_factory=Counter)

    def add(self, record: PacketRecord) -> None:
        self.records.append(record)
        self.protocols[record.protocol] += 1
        self.endpoints[record.source] += 1
        self.endpoints[record.destination] += 1


def decode_ipv4_packet(raw: bytes) -> PacketRecord | None:
    """Decode a raw IPv4 datagram (not Ethernet framing); ignore malformed input."""
    if len(raw) < 20 or raw[0] >> 4 != 4:
        return None
    header_length = (raw[0] & 0x0F) * 4
    total_length = int.from_bytes(raw[2:4], "big")
    if header_length < 20 or total_length < header_length or len(raw) < header_length:
        return None
    packet = raw[:min(len(raw), total_length)]
    try:
        source = str(ipaddress.IPv4Address(packet[12:16]))
        destination = str(ipaddress.IPv4Address(packet[16:20]))
    except ipaddress.AddressValueError:
        return None
    number = packet[9]
    protocols = {1: "ICMP", 6: "TCP", 17: "UDP"}
    protocol = protocols.get(number, f"IP-{number}")
    body = packet[header_length:]
    src_port = dst_port = None
    if number in (6, 17) and len(body) >= 4:
        src_port = int.from_bytes(body[:2], "big")
        dst_port = int.from_bytes(body[2:4], "big")
        if number == 6:
            protocol = "TCP"
            if len(body) >= 20:
                tcp_header_length = (body[12] >> 4) * 4
                if tcp_header_length >= 20 and len(body) >= tcp_header_length:
                    body = body[tcp_header_length:]
        else:
            protocol = "UDP"
            if len(body) >= 8:
                body = body[8:]
    return PacketRecord(source, destination, protocol, src_port, dst_port, body)


def record_from_scapy(packet: Any) -> PacketRecord | None:
    """Extract IPv4 details from a Scapy packet without modifying or sending it."""
    try:
        from scapy.layers.inet import IP, TCP, UDP
        if IP not in packet:
            return None
        layer = packet[IP]
        protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else {
            1: "ICMP", 6: "TCP", 17: "UDP"
        }.get(int(layer.proto), f"IP-{int(layer.proto)}")
        sport = dport = None
        if TCP in packet:
            sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        elif UDP in packet:
            sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)
        payload = bytes(layer.payload) if layer.payload else b""
        return PacketRecord(str(layer.src), str(layer.dst), protocol, sport, dport, payload)
    except (ImportError, AttributeError, TypeError, ValueError):
        return None


def payload_preview(payload: bytes, limit: int = 32) -> tuple[str, str]:
    """Return bounded hex and printable-ASCII views; non-printable bytes become dots."""
    if limit < 0:
        raise ValueError("preview limit must not be negative")
    clipped = payload[:limit]
    hex_text = clipped.hex(" ")
    ascii_text = "".join(chr(byte) if chr(byte) in string.printable and byte not in b"\r\n\t\x0b\x0c" else "." for byte in clipped)
    if len(payload) > limit:
        hex_text += " …"
        ascii_text += "…"
    return hex_text or "(empty)", ascii_text or "(empty)"


def format_record(record: PacketRecord, preview_bytes: int = 24) -> str:
    """Format one packet line and bounded payload preview."""
    ports = f" {record.source_port} -> {record.destination_port}" if record.source_port is not None else ""
    hex_view, ascii_view = payload_preview(record.payload, preview_bytes)
    return (f"{record.source}:{record.source_port or '-'} -> {record.destination}:"
            f"{record.destination_port or '-'}  {record.protocol}  payload={len(record.payload)} bytes\n"
            f"  hex: {hex_view}\n  ascii: {ascii_view}")


def render_summary(summary: CaptureSummary) -> str:
    """Render a deterministic compact summary."""
    protocols = ", ".join(f"{key}={summary.protocols[key]}" for key in sorted(summary.protocols)) or "none"
    return f"Packets inspected: {len(summary.records)}\nProtocols: {protocols}"
