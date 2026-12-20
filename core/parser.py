"""Parse nmap XML (-oX) output into PortInfo objects."""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET

from core.models import PortInfo


def parse_nmap_xml(path: str) -> list[PortInfo]:
    """Extract open ports with service/product/version from an nmap XML file.

    Returns an empty list when the file is missing or unparseable, so a failed
    scan never aborts the run.
    """
    if not os.path.exists(path):
        return []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return []

    ports: list[PortInfo] = []
    for p in root.iter("port"):
        state_el = p.find("state")
        state = state_el.get("state", "") if state_el is not None else ""
        if state != "open":
            continue
        svc = p.find("service")
        ports.append(
            PortInfo(
                port=int(p.get("portid", "0") or 0),
                protocol=p.get("protocol", ""),
                state=state,
                service=(svc.get("name", "") if svc is not None else ""),
                product=(svc.get("product", "") if svc is not None else ""),
                version=(svc.get("version", "") if svc is not None else ""),
                extraports=(svc.get("extrainfo", "") if svc is not None else ""),
            )
        )
    return ports
