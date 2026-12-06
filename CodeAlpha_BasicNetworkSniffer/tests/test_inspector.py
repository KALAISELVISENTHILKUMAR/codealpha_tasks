"""Tests require only Python's standard library."""
import unittest
from basic_network_sniffer.inspector import decode_ipv4_packet, payload_preview, CaptureSummary, render_summary


def udp_ipv4(payload: bytes = b"hello\x00world") -> bytes:
    udp_length = 8 + len(payload)
    udp = (12345).to_bytes(2, "big") + (53).to_bytes(2, "big") + udp_length.to_bytes(2, "big") + b"\x00\x00" + payload
    total = 20 + len(udp)
    header = bytes([0x45, 0]) + total.to_bytes(2, "big") + b"\x00\x01\x00\x00\x40\x11\x00\x00" + bytes([192, 0, 2, 10, 198, 51, 100, 20])
    return header + udp


class InspectorTests(unittest.TestCase):
    def test_decode_udp_metadata_and_payload(self):
        record = decode_ipv4_packet(udp_ipv4())
        self.assertIsNotNone(record)
        self.assertEqual((record.source, record.destination, record.protocol), ("192.0.2.10", "198.51.100.20", "UDP"))
        self.assertEqual((record.source_port, record.destination_port), (12345, 53))
        self.assertEqual(record.payload, b"hello\x00world")

    def test_reject_non_ipv4_and_truncated(self):
        self.assertIsNone(decode_ipv4_packet(b""))
        self.assertIsNone(decode_ipv4_packet(udp_ipv4()[:12]))
        self.assertIsNone(decode_ipv4_packet(bytes([0x65]) + bytes(40)))

    def test_preview_is_bounded_and_sanitized(self):
        hex_view, ascii_view = payload_preview(b"A\x00\nBC", 3)
        self.assertEqual(hex_view, "41 00 0a …")
        self.assertEqual(ascii_view, "A..…")

    def test_summary_counters(self):
        record = decode_ipv4_packet(udp_ipv4())
        summary = CaptureSummary()
        summary.add(record)
        self.assertEqual(summary.protocols["UDP"], 1)
        self.assertIn("Packets inspected: 1", render_summary(summary))


if __name__ == "__main__":
    unittest.main()
