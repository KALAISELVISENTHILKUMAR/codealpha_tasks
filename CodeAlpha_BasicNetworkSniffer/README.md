# Basic Network Sniffer

A small Python 3.11+ educational packet-inspection tool. It displays selected IPv4 packet metadata and a short, sanitized payload preview. It does not create, transmit, inject, modify, or exploit network traffic.

## Ethics and authorization

Inspect only traffic on an interface or a capture file that you own or are explicitly authorized to examine. Network monitoring may be regulated and can expose sensitive information. Obtain permission before capturing, follow organizational policy and applicable law, and protect or delete capture files responsibly. Live capture is deliberately opt-in, requires a named interface and an explicit authorization acknowledgement, and is bounded to at most 60 seconds and 500 packets. These guardrails do not themselves grant permission.

## What it shows

For IPv4 packets, the tool prints source/destination addresses, protocol, TCP/UDP ports where available, payload length, and a configurable hex/ASCII preview clipped to at most 128 bytes. Non-printable ASCII bytes are shown as dots. Payload previews are still potentially sensitive. A final summary counts inspected protocols and packets. The decoder ignores malformed or non-IPv4 packets.

## Architecture

- `src/basic_network_sniffer/inspector.py`: standard-library IPv4 decoding, Scapy record adaptation, bounded previews, and summary formatting.
- `src/basic_network_sniffer/cli.py`: argument validation, authorization confirmation, offline PCAP reading, and bounded live capture.
- `tests/test_inspector.py`: standard-library unit tests using synthetic packet bytes; no network access or elevated permissions required.

Scapy is optional. Core packet-decoding tests and imports use only the standard library. Scapy supplies the capture backend and PCAP reader; no custom raw-socket implementation is used.

## Installation and use

From this directory, install the project and optional capture dependency with `python -m pip install -e '.[capture]'`. For offline analysis, pass a permitted PCAP file, for example `basic-network-sniffer --pcap sample.pcap --i-understand-authorized`. For a short live capture, explicitly select an interface and acknowledge permission: `basic-network-sniffer --interface eth0 --duration 10 --count 25 --i-understand-authorized`. Substitute the interface name that you are authorized to monitor. Live capture may need operating-system privileges. Use `basic-network-sniffer --help` to see options. The CLI will refuse to inspect any input without the explicit authorization flag.

Tests can be run without installing Scapy or requiring elevated privileges: `python -m unittest discover -s tests -v` (from the project root).

## Limitations

This is a teaching example, not a production monitoring or forensic system. It reports IPv4 only; it does not decode IPv6, reassemble fragments, decrypt TLS, parse application protocols, validate checksums, or promise capture completeness. PCAP parsing depends on Scapy and processes at most the requested packet count. OS permissions, capture backend support, and interface naming vary by platform. Packet contents can include private data; previews are intentionally short but are not a privacy guarantee.

## Screenshots

_Not supplied: this repository has no captured screenshot. Add a screenshot here only after producing and reviewing one from an authorized, non-sensitive sample._

## Learning reflection

Building this project demonstrates how a bounded decoder can separate packet parsing from the capture backend, how IPv4 headers and UDP/TCP port fields can be interpreted, and how synthetic fixtures enable repeatable tests without privileged networking. It also reinforces that packet payloads are sensitive, parsing must handle malformed input, and useful guardrails include explicit authorization, constrained scope, duration and count limits, and minimized previews.

# CodeAlpha_BasicNetworkSniffer