"""
Live capture adapter (via Scapy when installed) plus synthetic RFC-compliant
traffic builder for deterministic testing and offline PCAP demonstration.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Callable, List, Optional, Tuple


def _build_ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1C46,
        0x4000,
        ttl,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return header + payload


def build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        1000,
        0,
        0x50,  # 20-byte TCP header
        flags,
        65535,
        0,
        0,
    )
    return _build_ipv4(src_ip, dst_ip, 6, tcp_header + payload)


def build_udp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes = b"",
) -> bytes:
    udp_len = 8 + len(payload)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return _build_ipv4(src_ip, dst_ip, 17, udp_header + payload)


def build_icmp_packet(src_ip: str, dst_ip: str, icmp_type: int = 8, code: int = 0) -> bytes:
    icmp_payload = struct.pack("!BBHHH", icmp_type, code, 0, 1, 1) + b"ping-diagnostic"
    return _build_ipv4(src_ip, dst_ip, 1, icmp_payload)


def generate_sample_capture() -> List[Tuple[float, bytes]]:
    """Build a realistic multi-protocol capture containing normal & anomalous flows."""
    base_ts = time.time()
    frames: List[Tuple[float, bytes]] = [
        (base_ts + 0.01, build_udp_packet("192.168.1.25", "8.8.8.8", 51420, 53, b"\xaa\xbbDNS-QUERY")),
        (base_ts + 0.05, build_icmp_packet("192.168.1.25", "1.1.1.1", icmp_type=8)),
        (base_ts + 0.10, build_tcp_packet("192.168.1.25", "10.0.0.10", 54210, 443, 0x18, b"\x16\x03\x01TLS-ClientHello")),
        # Simulated cleartext HTTP request containing SQL injection probe
        (
            base_ts + 0.18,
            build_tcp_packet(
                "192.168.1.88",
                "10.0.0.20",
                49210,
                80,
                0x18,
                b"GET /login?user=admin' OR '1'='1 HTTP/1.1\r\nHost: internal.lab\r\n\r\n",
            ),
        ),
        # Simulated FTP cleartext credential exposure
        (
            base_ts + 0.25,
            build_tcp_packet(
                "192.168.1.44",
                "10.0.0.30",
                50112,
                21,
                0x18,
                b"PASS SuperSecretLabPass\r\n",
            ),
        ),
    ]

    # Simulated SYN port scan burst from 192.168.1.99 across 6 distinct ports
    for idx, port in enumerate([22, 23, 80, 443, 3306, 8080]):
        frames.append(
            (base_ts + 0.30 + idx * 0.02, build_tcp_packet("192.168.1.99", "10.0.0.10", 40000 + idx, port, 0x02))
        )

    # Simulated TCP XMAS scan probe
    frames.append(
        (base_ts + 0.50, build_tcp_packet("192.168.1.99", "10.0.0.10", 40099, 445, 0x29))
    )

    return frames


def sniff_live_scapy(
    interface: Optional[str],
    count: int,
    bpf_filter: Optional[str],
    timeout: Optional[int],
    on_packet: Callable[[float, bytes], None],
) -> int:
    """Capture live packets using Scapy. Requires Scapy and elevated capture privileges."""
    try:
        from scapy.all import sniff  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Run 'pip install -r requirements.txt' for live capture, "
            "or use '--pcap <file>' / '--demo' for offline forensic inspection."
        ) from exc

    captured = 0

    def _handler(pkt) -> None:
        nonlocal captured
        captured += 1
        on_packet(float(getattr(pkt, "time", time.time())), bytes(pkt))

    sniff(
        iface=interface,
        count=count if count > 0 else 0,
        filter=bpf_filter,
        timeout=timeout,
        prn=_handler,
        store=False,
    )
    return captured
