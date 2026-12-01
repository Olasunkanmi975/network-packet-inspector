"""
Security anomaly detection engine for inspected network packets.
Flags SYN/port scans, cleartext protocol exposure, suspicious payloads, and malformed frames.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Set

from .dissector import DissectedPacket


CLEARTEXT_PORTS: Dict[int, str] = {
    21: "FTP (cleartext authentication)",
    23: "Telnet (unencrypted remote shell)",
    80: "HTTP (unencrypted web traffic)",
    110: "POP3 (cleartext mail retrieval)",
    143: "IMAP (cleartext mail retrieval)",
}

SUSPICIOUS_PATTERNS = [
    ("CLEARTEXT_CREDENTIALS", "HIGH", re.compile(rb"(?i)(authorization:\s*basic|pass\s+\S+|password=|passwd=)")),
    ("SQL_INJECTION_SIGNATURE", "HIGH", re.compile(rb"(?i)(union\s+select|or\s+1=1|'\s*or\s*'1'='1|drop\s+table)")),
    ("XSS_PAYLOAD_SIGNATURE", "MEDIUM", re.compile(rb"(?i)(<script\b|onerror\s*=|javascript:)")),
    ("SHELL_EXEC_SIGNATURE", "HIGH", re.compile(rb"(?i)(/bin/sh|/bin/bash|cmd\.exe|powershell\s+-enc)")),
]


@dataclass
class SecurityAlert:
    severity: str
    rule: str
    src_ip: str
    dst_ip: str
    detail: str
    timestamp: float

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "rule": self.rule,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "detail": self.detail,
            "timestamp": round(self.timestamp, 6),
        }


class AnomalyDetector:
    """Stateful packet anomaly detector for port scans, cleartext exposure, and payload inspection."""

    def __init__(self, syn_scan_threshold: int = 5) -> None:
        self.syn_scan_threshold = syn_scan_threshold
        self._syn_targets: Dict[str, Set[int]] = defaultdict(set)
        self._flagged_scanners: Set[str] = set()
        self.alerts: List[SecurityAlert] = []

    def inspect(self, pkt: DissectedPacket) -> List[SecurityAlert]:
        found: List[SecurityAlert] = []

        if pkt.malformed:
            found.append(
                SecurityAlert(
                    severity="HIGH",
                    rule="MALFORMED_PACKET",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    detail=pkt.malformed_reason or "Malformed protocol header",
                    timestamp=pkt.timestamp,
                )
            )
            self.alerts.extend(found)
            return found

        # 1. TCP SYN Scan & Xmas/Null Scan detection
        if pkt.protocol == "TCP":
            flags = set(pkt.tcp_flags)
            if flags == {"SYN"} and pkt.dst_port is not None:
                self._syn_targets[pkt.src_ip].add(pkt.dst_port)
                distinct_ports = len(self._syn_targets[pkt.src_ip])
                if distinct_ports >= self.syn_scan_threshold and pkt.src_ip not in self._flagged_scanners:
                    self._flagged_scanners.add(pkt.src_ip)
                    found.append(
                        SecurityAlert(
                            severity="HIGH",
                            rule="TCP_SYN_PORT_SCAN",
                            src_ip=pkt.src_ip,
                            dst_ip=pkt.dst_ip,
                            detail=f"Source probed {distinct_ports} distinct TCP ports with SYN packets",
                            timestamp=pkt.timestamp,
                        )
                    )
            elif {"FIN", "PSH", "URG"}.issubset(flags):
                found.append(
                    SecurityAlert(
                        severity="HIGH",
                        rule="TCP_XMAS_SCAN",
                        src_ip=pkt.src_ip,
                        dst_ip=pkt.dst_ip,
                        detail=f"XMAS scan flags detected targeting port {pkt.dst_port}",
                        timestamp=pkt.timestamp,
                    )
                )
            elif not flags:
                found.append(
                    SecurityAlert(
                        severity="MEDIUM",
                        rule="TCP_NULL_SCAN",
                        src_ip=pkt.src_ip,
                        dst_ip=pkt.dst_ip,
                        detail=f"TCP packet with zero flags set targeting port {pkt.dst_port}",
                        timestamp=pkt.timestamp,
                    )
                )

        # 2. Unencrypted cleartext protocol risk
        if pkt.dst_port in CLEARTEXT_PORTS and pkt.payload:
            found.append(
                SecurityAlert(
                    severity="LOW",
                    rule="UNENCRYPTED_PROTOCOL",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    detail=f"Cleartext payload observed on port {pkt.dst_port}: {CLEARTEXT_PORTS[pkt.dst_port]}",
                    timestamp=pkt.timestamp,
                )
            )

        # 3. Payload signature inspection
        if pkt.payload:
            for rule_name, severity, pattern in SUSPICIOUS_PATTERNS:
                if pattern.search(pkt.payload):
                    found.append(
                        SecurityAlert(
                            severity=severity,
                            rule=rule_name,
                            src_ip=pkt.src_ip,
                            dst_ip=pkt.dst_ip,
                            detail=f"Matched {rule_name} on {pkt.protocol} port {pkt.dst_port}",
                            timestamp=pkt.timestamp,
                        )
                    )

        self.alerts.extend(found)
        return found
