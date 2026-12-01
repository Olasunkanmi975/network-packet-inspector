# Network Traffic & Packet Inspection Utility

[![CI](https://github.com/Olasunkanmi975/network-packet-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/Olasunkanmi975/network-packet-inspector/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Protocol Dissector](https://img.shields.io/badge/Protocols-IPv4%20%7C%20TCP%20%7C%20UDP%20%7C%20ICMP-0EA5E9?style=flat-square)](https://datatracker.ietf.org/doc/html/rfc791)
[![Wireshark PCAP](https://img.shields.io/badge/Export-Wireshark%20PCAP%20%26%20JSON-10B981?style=flat-square)](https://www.wireshark.org/)

A real-time network traffic capture and diagnostic engine built with Python and Scapy, designed to dissect **IPv4 (RFC 791)**, **TCP (RFC 793)**, **UDP (RFC 768)**, and **ICMP (RFC 792)** headers, flag suspicious packet patterns, and export standard `.pcap` streams for cross-analysis in Wireshark.

![Packet Inspector CLI Demo](docs/demo.svg)

---

## Key Capabilities

- **RFC-Compliant Header Dissection**: Decodes Ethernet II and IPv4 headers, TTL, TCP flag bitmasks (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), UDP ports, and ICMP control types.
- **Stateful Anomaly & Threat Detection**:
  - Flags **TCP SYN port scans**, **XMAS scans** (`FIN+PSH+URG`), and **NULL scans**.
  - Identifies **unencrypted transmission risks** across HTTP, FTP, Telnet, POP3, and IMAP.
  - Scans payloads for **cleartext credential exposure**, **SQL injection**, **XSS**, and **shell execution** signatures.
  - Detects truncated and malformed protocol headers.
- **Wireshark & Forensics Interoperability**: Built-in binary Libpcap writer/reader exports standard `.pcap` files ready for direct inspection in Wireshark or `tcpdump`, plus structured JSON audit reports.
- **Zero-Friction Offline & Live Modes**: Supports live sniffing via Scapy (`--interface`), offline forensic PCAP analysis (`--pcap`), and a built-in diagnostic simulation (`--demo`).

---

## Project Structure

```text
network-packet-inspector/
├── packet_inspector.py               # CLI executable entrypoint
├── src/packet_inspector/
│   ├── dissector.py                  # RFC 791/793/768/792 binary packet dissector
│   ├── detector.py                   # Stateful port-scan & payload anomaly engine
│   ├── pcap_io.py                    # Standard Libpcap (.pcap) reader/writer
│   ├── capture.py                    # Live Scapy capture adapter & sample generator
│   └── cli.py                        # Command-line interface & audit exporter
├── tests/
│   └── test_inspector.py             # Unit tests for dissection, PCAP I/O, and alerts
├── Dockerfile                        # Containerized runtime
└── requirements.txt                  # Optional Scapy dependency for live sniffing
```

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/Olasunkanmi975/network-packet-inspector.git
cd network-packet-inspector

# Install live-capture dependency (optional for --pcap and --demo modes)
pip install -r requirements.txt

# Run the built-in diagnostic inspection and export a Wireshark PCAP + JSON report
python packet_inspector.py --demo --export-pcap demo_capture.pcap --export-json audit.json

# Inspect an existing Wireshark PCAP file
python packet_inspector.py --pcap demo_capture.pcap

# Live capture on an interface (requires root / Administrator & libpcap/Npcap)
sudo python packet_inspector.py --interface eth0 --count 100 --filter "tcp or udp" --export-pcap live.pcap
```

---

## Sample Output

```text
========================================================================================
 Network Traffic & Packet Inspection Utility — Abubakar O. Kamarudeen
========================================================================================
[*] Mode: Built-in multi-protocol diagnostic simulation

#001 | UDP  | 192.168.1.25:51420    -> 8.8.8.8:53            | TTL= 64 |   39B |
#002 | ICMP | 192.168.1.25          -> 1.1.1.1               | TTL= 64 |   43B | icmp=Echo Request
#003 | TCP  | 192.168.1.25:54210    -> 10.0.0.10:443         | TTL= 64 |   58B | flags=[PSH,ACK]
#004 | TCP  | 192.168.1.88:49210    -> 10.0.0.20:80          | TTL= 64 |  105B | flags=[PSH,ACK]
     [!] ALERT [LOW] UNENCRYPTED_PROTOCOL: Cleartext payload observed on port 80: HTTP (unencrypted web traffic)
     [!] ALERT [HIGH] SQL_INJECTION_SIGNATURE: Matched SQL_INJECTION_SIGNATURE on TCP port 80
#005 | TCP  | 192.168.1.44:50112    -> 10.0.0.30:21          | TTL= 64 |   65B | flags=[PSH,ACK]
     [!] ALERT [LOW] UNENCRYPTED_PROTOCOL: Cleartext payload observed on port 21: FTP (cleartext authentication)
     [!] ALERT [HIGH] CLEARTEXT_CREDENTIALS: Matched CLEARTEXT_CREDENTIALS on TCP port 21
#010 | TCP  | 192.168.1.99:40004    -> 10.0.0.10:3306        | TTL= 64 |   40B | flags=[SYN]
     [!] ALERT [HIGH] TCP_SYN_PORT_SCAN: Source probed 5 distinct TCP ports with SYN packets
#012 | TCP  | 192.168.1.99:40099    -> 10.0.0.10:445         | TTL= 64 |   40B | flags=[FIN,PSH,URG]
     [!] ALERT [HIGH] TCP_XMAS_SCAN: XMAS scan flags detected targeting port 445
----------------------------------------------------------------------------------------
[*] Inspected 12 packet(s) (ICMP=1, TCP=10, UDP=1) | Alerts: 6
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Author

**Abubakar Olasunkanmi Kamarudeen** — Final-Year B.Sc. Cybersecurity Student, AI Engineer & IT Support Specialist  
[Portfolio](https://cybersec-portfolio.vercel.app) · [LinkedIn](https://www.linkedin.com/in/abubakar-kamarudeen-91b06038a/) · [TryHackMe](https://tryhackme.com/p/kamzentertainer)
