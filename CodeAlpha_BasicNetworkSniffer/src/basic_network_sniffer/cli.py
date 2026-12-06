"""Command-line interface for authorized, bounded packet inspection."""
from __future__ import annotations
import argparse
import sys
from pathlib import Path
from .inspector import CaptureSummary, format_record, record_from_scapy, render_summary

MAX_PACKETS = 500
MAX_SECONDS = 60


def _scapy():
    try:
        import scapy  # noqa: F401
        from scapy.all import sniff, rdpcap
        return sniff, rdpcap
    except ImportError as exc:
        raise RuntimeError("Scapy is optional and required for live capture/PCAP input. Install with: python -m pip install '.[capture]'") from exc


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="basic-network-sniffer", description="Educational, read-only packet metadata inspector")
    source = result.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface", help="one explicitly named interface (live capture)")
    source.add_argument("--pcap", type=Path, help="read an existing PCAP file offline")
    result.add_argument("--duration", type=int, default=10, help=f"live capture seconds (1-{MAX_SECONDS}; default 10)")
    result.add_argument("--count", type=int, default=25, help=f"maximum packets to inspect (1-{MAX_PACKETS}; default 25)")
    result.add_argument("--preview-bytes", type=int, default=24, help="maximum payload bytes shown per packet (0-128)")
    result.add_argument("--i-understand-authorized", action="store_true", help="confirm you have permission to inspect this traffic")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if not args.i_understand_authorized:
        print("Permission required: inspect only traffic and systems you own or are explicitly authorized to monitor.", file=sys.stderr)
        return 2
    if not 1 <= args.count <= MAX_PACKETS or not 0 <= args.preview_bytes <= 128:
        print(f"Error: --count must be 1-{MAX_PACKETS}; --preview-bytes must be 0-128.", file=sys.stderr)
        return 2
    if args.interface and not 1 <= args.duration <= MAX_SECONDS:
        print(f"Error: live --duration must be 1-{MAX_SECONDS} seconds.", file=sys.stderr)
        return 2
    if args.pcap and not args.pcap.is_file():
        print(f"Error: PCAP file not found: {args.pcap}", file=sys.stderr)
        return 2
    if args.interface:
        print(f"AUTHORIZED USE ONLY: capturing on explicitly selected interface {args.interface!r} for at most {args.duration}s / {args.count} packets.", file=sys.stderr)
    try:
        sniff, rdpcap = _scapy()
        if args.interface:
            packets = sniff(iface=args.interface, timeout=args.duration, count=args.count, store=True)
        else:
            packets = rdpcap(str(args.pcap), count=args.count)
    except (RuntimeError, OSError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    summary = CaptureSummary()
    for packet in packets:
        record = record_from_scapy(packet)
        if record is not None:
            summary.add(record)
            print(format_record(record, args.preview_bytes))
    print(render_summary(summary))
    if args.interface:
        print("Note: capture may require OS privileges; only authorized IPv4 packets are displayed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
