"""
Helper for loading shares from files by tests and runtime components.

This module consolidates commonly repeated code such as parsing Shamir
share files written by `registrar.py` and `admin.py` to avoid duplication.
"""
from pathlib import Path
from typing import List, Tuple
import json

Share = Tuple[int, int]


def load_shares_from_dir(shares_dir: str) -> List[Share]:
    # Load all `share_*.txt` files from `shares_dir` and parse them.
    p = Path(shares_dir)
    if not p.exists() or not p.is_dir():
        return []

    shares: List[Share] = []
    for path in sorted(p.glob("share_*.txt")):
        try:
            text = path.read_text(encoding="utf-8").strip()
            if not text:
                continue

            obj = json.loads(text)
            idx = int(obj.get("index"))
            val = obj.get("value")
            if isinstance(val, str) and val.startswith("0x"):
                y = int(val, 16)
            else:
                y = int(val)
                
            shares.append((idx, y))
        except Exception:
            continue # Best-effort: skip files that cannot be parsed

    return shares
