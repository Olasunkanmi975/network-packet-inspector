"""Command-line interface for the Network Traffic & Packet Inspection Utility."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import List, Tuple

from .capture import generate_sample_capture, sniff_live_scapy
from .detector import AnomalyDetector
from .dissector import DissectedPacket, dissect_ipv4_packet
from .pcap_io import read_pcap, write_pcap


def format_packet_row(index: int, pkt: DissectedPacket) -> str:
    src = f"{pkt.src_ip}:{pkt.src_port}" if pkt.src_port is not None else pkt.src_ip
    dst = f"{pkt.dst_ip}:{pkt.dst_port}" if pkt.dst_port is not None else pkt.dst_ip
    extra = ""
    if pkt.protocol == "TCP":
        extra = f"flags=[{','.join(pkt.tcp_flags) or 'NONE'}]"
    elif pkt.protocol == "ICMP" and pkt.icmp_label:
        extra = f"icmp={pkt.icmp_label}"
    elif pkt.malformed:
        extra = f"MALFORMED: {pkt.malformed_reason}"
    return f"#{index:03d} | {pkt.protocol:4s} | {src:21s} -> {dst:21s} | TTL={pkt.ttl:3d} | {pkt.raw_length:4d}B | {extra}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packet_inspector",
        description="Real-time network packet inspector, anomaly detector, and Wireshark PCAP exporter.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-i", "--interface", help="Network interface for live Scapy capture (e.g. eth0, wlan0)")
    source.add_argument("-r", "--pcap", help="Read and inspect an existing Wireshark .pcap file")
    source.add_argument("--demo", action="store_true", help="Run diagnostic inspection on a built-in sample capture")

    parser.add_argument("-c", "--count", type=int, default=50, help="Maximum packets to capture in live mode (default: 50)")
    parser.add_argument("-f", "--filter", dest="bpf_filter", help="Optional BPF capture filter (e.g. 'tcp or udp')")
    parser.add_argument("--protocol", choices=["TCP", "UDP", "ICMP"], help="Filter displayed & exported packets by L4 protocol")
    parser.add_argument("--timeout", type=int, default=15, help="Live capture timeout in seconds (default: 15)")
    parser.add_argument("--syn-threshold", type=int, default=5, help="Distinct SYN ports before alerting scan (default: 5)")
    parser.add_argument("--export-pcap", help="Export captured frames to a Wireshark-compatible .pcap file")
    parser.add_argument("--export-json", help="Export structured audit report (packets + alerts) to JSON")
    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    detector = AnomalyDetector(syn_scan_threshold=args.syn_threshold)
    dissected: List[DissectedPacket] = []
    raw_frames: List[Tuple[float, bytes]] = []
    proto_counts: Counter[str] = Counter()

    print("=" * 88)
    print(" Network Traffic & Packet Inspection Utility — Abubakar O. Kamarudeen")
    print("=" * 88)

    def process_frame(ts: float, frame: bytes) -> None:
        pkt = dissect_ipv4_packet(frame, timestamp=ts)
        if args.protocol and pkt.protocol != args.protocol:
            return
        raw_frames.append((ts, frame))
        dissected.append(pkt)
        proto_counts[pkt.protocol] += 1
        print(format_packet_row(len(dissected), pkt))
        for alert in detector.inspect(pkt):
            print(f"     [!] ALERT [{alert.severity}] {alert.rule}: {alert.detail}")

    try:
        if args.demo:
            print("[*] Mode: Built-in multi-protocol diagnostic simulation\n")
            for ts, frame in generate_sample_capture():
                process_frame(ts, frame)
        elif args.pcap:
            print(f"[*] Mode: Offline PCAP analysis ({args.pcap})\n")
            for ts, frame in read_pcap(args.pcap):
                process_frame(ts, frame)
        else:
            print(f"[*] Mode: Live Scapy capture on interface '{args.interface}' (count={args.count})\n")
            sniff_live_scapy(
                interface=args.interface,
                count=args.count,
                bpf_filter=args.bpf_filter,
                timeout=args.timeout,
                on_packet=process_frame,
            )
    except Exception as exc:
        print(f"[-] Capture error: {exc}", file=sys.stderr)
        return 2

    print("-" * 88)
    summary_parts = ", ".join(f"{proto}={cnt}" for proto, cnt in sorted(proto_counts.items()))
    print(f"[*] Inspected {len(dissected)} packet(s) ({summary_parts or 'none'}) | Alerts: {len(detector.alerts)}")

    if args.export_pcap:
        written = write_pcap(args.export_pcap, raw_frames)
        print(f"[+] Exported {written} frame(s) to Wireshark PCAP: {args.export_pcap}")

    if args.export_json:
        report = {
            "summary": {
                "packets_inspected": len(dissected),
                "protocols": dict(proto_counts),
                "alerts_count": len(detector.alerts),
            },
            "alerts": [a.to_dict() for a in detector.alerts],
            "packets": [p.to_dict() for p in dissected],
        }
        out_path = Path(args.export_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Exported JSON audit report: {args.export_json}")

    return 1 if detector.alerts else 0


if __name__ == "__main__":
    sys.exit(main())
