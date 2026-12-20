"""Data models shared across enumr8."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class PortInfo:
    """One open port discovered by nmap."""

    port: int
    protocol: str  # "tcp" | "udp"
    state: str
    service: str
    product: str = ""
    version: str = ""
    extraports: str = ""

    def service_version(self) -> str:
        parts = [p for p in (self.product, self.version) if p]
        return " ".join(parts)

    def endpoint(self) -> str:
        return f"{self.port}/{self.protocol}"


@dataclass
class CommandRecord:
    """Audit record for one external command execution."""

    command: str
    module: str
    timestamp: str
    exit_code: int | None
    duration_s: float


@dataclass
class Note:
    """A single notable finding produced by a module."""

    module: str
    service: str
    kind: str  # e.g. "anonymous-ftp", "null-smb-session"
    detail: str
    severity: str = "info"  # info | notable | interesting


@dataclass
class TargetFindings:
    """Structured findings for one target."""

    target: str
    scanned_at: str
    open_ports: list[PortInfo] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    searchsploit: dict[str, str] = field(default_factory=dict)
    commands: list[CommandRecord] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "target": self.target,
                "scanned_at": self.scanned_at,
                "open_ports": [asdict(p) for p in self.open_ports],
                "notes": [asdict(n) for n in self.notes],
                "searchsploit": self.searchsploit,
                "commands": [asdict(c) for c in self.commands],
            },
            indent=2,
            ensure_ascii=False,
        )
