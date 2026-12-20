"""Service-based module dispatch (plugin registry)."""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from core.models import Note, PortInfo

log = logging.getLogger("enumr8.dispatcher")


@runtime_checkable
class ServiceModule(Protocol):
    """Common interface every module implements."""

    name: str

    def can_handle(self, port: PortInfo) -> bool: ...

    def run(self, target: str, port: PortInfo, ctx: "ModuleContext") -> list[Note]: ...


@dataclass
class ModuleContext:
    runner: object
    scans_dir: str
    wordlist: str | None = None
    timing: str = "T3"
    hostname: str | None = None
    verbose: bool = False


def discover_modules(modules_dir: str | None = None) -> list[ServiceModule]:
    """Import every *_module.py in modules/ that exposes a MODULE instance."""
    import modules

    found: list[ServiceModule] = []
    package_dir = modules_dir or str(Path(modules.__file__).parent)
    for info in sorted(pkgutil.iter_modules([package_dir]), key=lambda i: i.name):
        if info.name in {"base", "__init__"} or not info.name.endswith("_module"):
            continue
        try:
            mod = importlib.import_module(f"modules.{info.name}")
        except Exception:
            log.exception("failed to import module file %s", info.name)
            continue
        instance = getattr(mod, "MODULE", None)
        if instance is None:
            log.warning("modules/%s.py defines no MODULE instance", info.name)
            continue
        if not isinstance(instance, ServiceModule):
            log.warning("MODULE in %s does not implement the ServiceModule API", info.name)
            continue
        found.append(instance)
    return found


def select_modules(
    modules: list[ServiceModule], ports: list[PortInfo]
) -> list[tuple[ServiceModule, PortInfo]]:
    """Pair each open port with the modules that can handle it."""
    pairs: list[tuple[ServiceModule, PortInfo]] = []
    for port in ports:
        for m in modules:
            try:
                if m.can_handle(port):
                    pairs.append((m, port))
            except Exception:  # a broken module must not stop the rest
                log.exception("can_handle failed for module %s", getattr(m, "name", m))
    return pairs
