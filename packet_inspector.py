#!/usr/bin/env python3
"""CLI entrypoint for Network Traffic & Packet Inspection Utility."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from packet_inspector.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
