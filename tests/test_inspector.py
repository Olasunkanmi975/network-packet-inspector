import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from packet_inspector.capture import build_icmp_packet, build_tcp_packet, build_udp_packet, generate_sample_capture
from packet_inspector.detector import AnomalyDetector
from packet_inspector.dissector import dissect_ipv4_packet
from packet_inspector.pcap_io import read_pcap, write_pcap


class TestPacketInspector(unittest.TestCase):
    def test_dissect_tcp_packet(self):
        raw = build_tcp_packet("192.168.1.10", "10.0.0.5", 55000, 443, 0x12, b"hello")
        pkt = dissect_ipv4_packet(raw, timestamp=1700000000.5)
        self.assertFalse(pkt.malformed)
        self.assertEqual(pkt.protocol, "TCP")
        self.assertEqual(pkt.src_ip, "192.168.1.10")
        self.assertEqual(pkt.dst_ip, "10.0.0.5")
        self.assertEqual(pkt.src_port, 55000)
        self.assertEqual(pkt.dst_port, 443)
        self.assertEqual(set(pkt.tcp_flags), {"SYN", "ACK"})
        self.assertEqual(pkt.payload, b"hello")

    def test_dissect_udp_and_icmp(self):
        udp = dissect_ipv4_packet(build_udp_packet("10.0.0.1", "8.8.8.8", 12345, 53, b"dns"))
        self.assertEqual(udp.protocol, "UDP")
        self.assertEqual(udp.dst_port, 53)

        icmp = dissect_ipv4_packet(build_icmp_packet("10.0.0.1", "1.1.1.1", icmp_type=8))
        self.assertEqual(icmp.protocol, "ICMP")
        self.assertEqual(icmp.icmp_label, "Echo Request")

    def test_malformed_truncated_packet(self):
        pkt = dissect_ipv4_packet(b"\x45\x00\x00")
        self.assertTrue(pkt.malformed)

    def test_pcap_round_trip_wireshark_format(self):
        frames = generate_sample_capture()
        with tempfile.TemporaryDirectory() as tmp:
            pcap_file = Path(tmp) / "capture.pcap"
            count = write_pcap(pcap_file, frames)
            self.assertEqual(count, len(frames))
            loaded = read_pcap(pcap_file)
            self.assertEqual(len(loaded), len(frames))
            first = dissect_ipv4_packet(loaded[0][1], timestamp=loaded[0][0])
            self.assertEqual(first.protocol, "UDP")
            self.assertEqual(first.dst_port, 53)

    def test_anomaly_detector_flags_syn_scan_sqli_and_xmas(self):
        detector = AnomalyDetector(syn_scan_threshold=5)
        for ts, frame in generate_sample_capture():
            detector.inspect(dissect_ipv4_packet(frame, timestamp=ts))

        rules = {a.rule for a in detector.alerts}
        self.assertIn("TCP_SYN_PORT_SCAN", rules)
        self.assertIn("TCP_XMAS_SCAN", rules)
        self.assertIn("SQL_INJECTION_SIGNATURE", rules)
        self.assertIn("CLEARTEXT_CREDENTIALS", rules)

    def test_cli_protocol_filter_json_export(self):
        import json
        from packet_inspector.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "udp_only.json"
            exit_code = cli_main(["--demo", "--protocol", "UDP", "--export-json", str(out_json)])
            self.assertEqual(exit_code, 0)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["packets_inspected"], 1)
            self.assertEqual(report["summary"]["protocols"], {"UDP": 1})


if __name__ == "__main__":
    unittest.main()
