"""Helpers shared by all service modules."""
from __future__ import annotations

import socket

from core.models import Note, PortInfo
from core.output import safe_name, save_output  # re-exported for modules

__all__ = ["save_output", "safe_name", "note", "service_names", "banner_grab"]


def note(
    module: str, port: PortInfo, kind: str, detail: str, severity: str = "info"
) -> Note:
    return Note(
        module=module,
        service=port.endpoint(),
        kind=kind,
        detail=detail,
        severity=severity,
    )


def service_names(port: PortInfo) -> set[str]:
    """Normalize the set of names a port may be matched against."""
    s = {port.service.lower(), port.product.lower(), port.version.lower()}
    s.discard("")
    return s


def banner_grab(
    host: str, port: int, timeout: float = 5.0, payload: bytes = b"", size: int = 4096
) -> str:
    """Read a service banner over a raw socket (cross-platform nc replacement)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if payload:
                sock.sendall(payload)
            data = sock.recv(size)
    except OSError as exc:
        return f"<banner grab failed: {exc}>"
    return data.decode("utf-8", "replace")
