"""Phase 1: port discovery and service/version detection with nmap.

nmap is invoked with ``-oA <base>``, which writes ``<base>.nmap`` (human text),
``<base>.xml`` (XML, parsed here) and ``<base>.gnmap`` (grepable).
"""
from __future__ import annotations

import os

from core.models import PortInfo
from core.parser import parse_nmap_xml
from core.runner import CommandRunner, RunResult

TCP_FULL_TIMEOUT = 1800
SERVICE_TIMEOUT = 1800
UDP_TIMEOUT = 600

_SCRIPT = "nmap"  # module label used for command records


def run_phase1(
    target: str,
    runner: CommandRunner,
    scans_dir: str,
    min_rate: int,
    timing: str,
    threads: int,
    udp: bool = True,
) -> list[PortInfo]:
    """Fast full-TCP scan, then -sC -sV on discovered ports; optional UDP top-20."""
    os.makedirs(scans_dir, exist_ok=True)
    t_flag = _timing_flag(timing)

    tcp_base = os.path.join(scans_dir, "tcp_all")
    fast = runner.run(
        "phase1-tcp-full",
        ["nmap", "-p-", t_flag, "--min-rate", str(max(1, min_rate)),
         "-Pn", "-n", "-oA", tcp_base, target],
        timeout=TCP_FULL_TIMEOUT,
    )
    ports = _discovered_ports(tcp_base, fast)
    if not ports:
        return []

    port_spec = ",".join(str(p) for p in sorted(ports))
    svc_base = os.path.join(scans_dir, "tcp_service")
    svc = runner.run(
        "phase1-service-scan",
        ["nmap", "-sC", "-sV", t_flag, "-Pn", "-n",
         "--min-parallelism", str(max(1, threads)),
         "-p", port_spec, "-oA", svc_base, target],
        timeout=SERVICE_TIMEOUT,
    )

    svc_xml = svc_base + ".xml"
    svc_ports = parse_nmap_xml(svc_xml) if os.path.exists(svc_xml) else []
    if not svc_ports:
        # XML output missing (nmap absent, timed out or failed): fall back to
        # the bare open-port list so Phase 2 can still match modules by
        # port/service, even though product/version strings are lost.
        svc_ports = _guess_services(ports, svc)

    if udp:
        udp_base = os.path.join(scans_dir, "udp_top20")
        runner.run(
            "phase1-udp-top20",
            ["nmap", "-sU", "--top-ports", "20", t_flag, "-Pn", "-n",
             "-oA", udp_base, target],
            timeout=UDP_TIMEOUT,
        )
        svc_ports = _merge_ports(svc_ports, parse_nmap_xml(udp_base + ".xml"))

    return svc_ports


def _timing_flag(timing: str) -> str:
    """Normalize 'T3' / '3' / '-T3' to nmap's '-T3' form."""
    t = (timing or "3").strip().upper().lstrip("-")
    if not t.startswith("T"):
        t = "T" + t
    return "-" + t


def _discovered_ports(base: str, result: RunResult) -> set[int]:
    """Ports from the full scan: parse XML if present, else scrape stdout."""
    xml_path = base + ".xml"
    if os.path.exists(xml_path):
        found = {p.port for p in parse_nmap_xml(xml_path)}
        if found:
            return found

    found: set[int] = set()
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if "/tcp" in line and "open" in line:
            head = line.split("/tcp", 1)[0]
            digits = "".join(ch for ch in head if ch.isdigit())
            if digits:
                found.add(int(digits))
    return found


def _guess_services(ports: set[int], result: RunResult) -> list[PortInfo]:
    """Build bare PortInfo entries from the service-scan stdout."""
    names: dict[int, str] = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and "/tcp" in parts[0] and "open" in parts[1]:
            digits = "".join(ch for ch in parts[0].split("/", 1)[0] if ch.isdigit())
            if digits:
                names[int(digits)] = parts[2]
    return [
        PortInfo(port=p, protocol="tcp", state="open", service=names.get(p, ""))
        for p in sorted(ports)
    ]


def _merge_ports(base_ports: list[PortInfo], extra: list[PortInfo]) -> list[PortInfo]:
    seen = {(p.port, p.protocol) for p in base_ports}
    merged = list(base_ports)
    for p in extra:
        if (p.port, p.protocol) not in seen:
            seen.add((p.port, p.protocol))
            merged.append(p)
    return merged
