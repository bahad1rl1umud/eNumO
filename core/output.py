"""Helpers for persisting raw tool output into the scans/ directory."""
from __future__ import annotations

import os
import re

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(name: str) -> str:
    """Turn arbitrary text into a filesystem-safe file name."""
    cleaned = _UNSAFE.sub("_", name).strip("._")
    return cleaned or "output"


def save_output(scans_dir: str, name: str, content: str) -> str:
    """Write raw tool output into scans/, one file per command."""
    os.makedirs(scans_dir, exist_ok=True)
    path = os.path.join(scans_dir, safe_name(name))
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(content or "")
    return path
