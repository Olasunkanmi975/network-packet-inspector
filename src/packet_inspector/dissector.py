"""
RFC-compliant binary packet dissector for Ethernet, IPv4 (RFC 791),
TCP (RFC 793), UDP (RFC 768), and ICMP (RFC 792).
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional


PROTOCOL_MAP: Dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

TCP_FLAG_MASKS = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
)

ICMP_TYPES: Dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    8: "Echo Request",
    11: "Time Exceeded",
}


@dataclass
class DissectedPacket:
    timestamp: float
    raw_length: int
    version: int
    ihl: int
    ttl: int
    protocol_num: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: List[str] = field(default_factory=list)
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    icmp_label: Optional[str] = None
    payload: bytes = b""
    malformed: bool = False
    malformed_reason: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "timestamp": round(self.timestamp, 6),
            "length": self.raw_length,
            "ipv4": {
                "version": self.version,
                "ihl": self.ihl,
                "ttl": self.ttl,
                "protocol": self.protocol,
                "src_ip": self.src_ip,
                "dst_ip": self.dst_ip,
            },
            "transport": {
                "src_port": self.src_port,
                "dst_port": self.dst_port,
                "tcp_flags": self.tcp_flags,
                "icmp_type": self.icmp_type,
                "icmp_code": self.icmp_code,
                "icmp_label": self.icmp_label,
            },
            "payload_preview": self.payload[:96].decode("utf-8", errors="replace"),
            "malformed": self.malformed,
            "malformed_reason": self.malformed_reason,
        }


def decode_tcp_flags(flags_byte: int) -> List[str]:
    return [name for mask, name in TCP_FLAG_MASKS if flags_byte & mask]


def strip_ethernet_header(frame: bytes) -> bytes:
    """Strip a 14-byte Ethernet II frame header if EtherType is IPv4 (0x0800)."""
    if len(frame) >= 34:
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype == 0x0800 and (frame[14] >> 4) == 4:
            return frame[14:]
    return frame


def dissect_ipv4_packet(raw_data: bytes, timestamp: float = 0.0) -> DissectedPacket:
    """Dissect a raw IPv4 packet (or Ethernet II frame encapsulating IPv4)."""
    ip_data = strip_ethernet_header(raw_data)

    if len(ip_data) < 20:
        return DissectedPacket(
            timestamp=timestamp,
            raw_length=len(raw_data),
            version=0,
            ihl=0,
            ttl=0,
            protocol_num=0,
            protocol="UNKNOWN",
            src_ip="0.0.0.0",
            dst_ip="0.0.0.0",
            malformed=True,
            malformed_reason=f"Truncated IPv4 header ({len(ip_data)} bytes < 20)",
        )

    ver_ihl, _tos, total_len, _ident, _flags_frag, ttl, proto_num, _checksum, src, dst = (
        struct.unpack("!BBHHHBBH4s4s", ip_data[:20])
    )
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    src_ip = socket.inet_ntoa(src)
    dst_ip = socket.inet_ntoa(dst)
    protocol = PROTOCOL_MAP.get(proto_num, f"PROTO-{proto_num}")

    if version != 4 or ihl < 20 or len(ip_data) < ihl:
        return DissectedPacket(
            timestamp=timestamp,
            raw_length=len(raw_data),
            version=version,
            ihl=ihl,
            ttl=ttl,
            protocol_num=proto_num,
            protocol=protocol,
            src_ip=src_ip,
            dst_ip=dst_ip,
            malformed=True,
            malformed_reason=f"Invalid IPv4 version={version} or IHL={ihl}",
        )

    pkt = DissectedPacket(
        timestamp=timestamp,
        raw_length=len(raw_data),
        version=version,
        ihl=ihl,
        ttl=ttl,
        protocol_num=proto_num,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )

    if total_len < ihl:
        pkt.malformed = True
        pkt.malformed_reason = f"Declared IPv4 total_length ({total_len}) < IHL ({ihl})"
        return pkt

    l4_data = ip_data[ihl:total_len] if total_len <= len(ip_data) else ip_data[ihl:]

    if proto_num == 6:  # TCP (RFC 793)
        if len(l4_data) < 20:
            pkt.malformed = True
            pkt.malformed_reason = f"Truncated TCP header ({len(l4_data)} bytes)"
            return pkt
        src_port, dst_port, _seq, _ack, offset_reserved, flags_byte = struct.unpack(
            "!HHLLBB", l4_data[:14]
        )
        tcp_header_len = (offset_reserved >> 4) * 4
        if tcp_header_len < 20 or len(l4_data) < tcp_header_len:
            pkt.malformed = True
            pkt.malformed_reason = f"Invalid TCP data offset ({tcp_header_len} bytes)"
            return pkt
        pkt.src_port = src_port
        pkt.dst_port = dst_port
        pkt.tcp_flags = decode_tcp_flags(flags_byte)
        pkt.payload = l4_data[tcp_header_len:]

    elif proto_num == 17:  # UDP (RFC 768)
        if len(l4_data) < 8:
            pkt.malformed = True
            pkt.malformed_reason = f"Truncated UDP header ({len(l4_data)} bytes)"
            return pkt
        src_port, dst_port, _udp_len, _udp_checksum = struct.unpack("!HHHH", l4_data[:8])
        pkt.src_port = src_port
        pkt.dst_port = dst_port
        pkt.payload = l4_data[8:]

    elif proto_num == 1:  # ICMP (RFC 792)
        if len(l4_data) < 4:
            pkt.malformed = True
            pkt.malformed_reason = f"Truncated ICMP header ({len(l4_data)} bytes)"
            return pkt
        icmp_type, icmp_code, _icmp_checksum = struct.unpack("!BBH", l4_data[:4])
        pkt.icmp_type = icmp_type
        pkt.icmp_code = icmp_code
        pkt.icmp_label = ICMP_TYPES.get(icmp_type, f"Type {icmp_type}")
        pkt.payload = l4_data[8:] if len(l4_data) >= 8 else b""

    else:
        pkt.payload = l4_data

    return pkt
