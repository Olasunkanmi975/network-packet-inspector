"""
Standard Libpcap (.pcap) binary reader and writer compatible with Wireshark and tcpdump.
Uses Link-Layer Type 1 (Ethernet) or 101 (Raw IPv4).
"""

from __future__ import annotations

import struct
import time
from pathlib import Path
from typing import Iterable, List, Tuple


PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101


def wrap_ethernet_ipv4(
    ipv4_packet: bytes,
    src_mac: bytes = b"\x02\x00\x00\x00\x00\x01",
    dst_mac: bytes = b"\x02\x00\x00\x00\x00\x02",
) -> bytes:
    """Wrap a raw IPv4 packet inside a standard 14-byte Ethernet II frame."""
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ipv4_packet


def write_pcap(
    output_path: str | Path,
    packets: Iterable[Tuple[float, bytes]],
    linktype: int = LINKTYPE_ETHERNET,
) -> int:
    """Write timestamped packet frames to a standard Wireshark-compatible PCAP file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0

    with path.open("wb") as handle:
        # Global PCAP header (24 bytes, little-endian)
        handle.write(struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, linktype))
        for ts, frame in packets:
            ts_val = ts if ts > 0 else time.time()
            ts_sec = int(ts_val)
            ts_usec = int((ts_val - ts_sec) * 1_000_000)
            frame_bytes = frame
            if linktype == LINKTYPE_ETHERNET and len(frame_bytes) >= 20 and (frame_bytes[0] >> 4) == 4:
                frame_bytes = wrap_ethernet_ipv4(frame_bytes)
            handle.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame_bytes), len(frame_bytes)))
            handle.write(frame_bytes)
            count += 1

    return count


def read_pcap(input_path: str | Path) -> List[Tuple[float, bytes]]:
    """Read timestamped packet frames from a standard Libpcap (.pcap) file."""
    path = Path(input_path)
    raw = path.read_bytes()
    if len(raw) < 24:
        raise ValueError(f"Invalid PCAP file (too short): {path}")

    magic = struct.unpack("<I", raw[:4])[0]
    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise ValueError(f"Unsupported PCAP magic header: 0x{magic:08x}")

    packets: List[Tuple[float, bytes]] = []
    offset = 24
    total_len = len(raw)

    while offset + 16 <= total_len:
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
            endian + "IIII", raw[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > total_len:
            break
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        packets.append((ts_sec + ts_usec / 1_000_000.0, frame))

    return packets
