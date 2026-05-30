from __future__ import annotations

import sys
from pathlib import Path


def activate_local_vendor() -> None:
    vendor = Path(__file__).resolve().parents[1] / ".vendor"
    if vendor.exists():
        vendor_path = str(vendor)
        if vendor_path not in sys.path:
            sys.path.insert(0, vendor_path)
