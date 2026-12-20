"""SNMP: snmpwalk with common communities, onesixtyone community probe."""
from __future__ import annotations

import os

from core.models import Note, PortInfo
from modules.base import note, save_output

_COMMUNITIES = ["public", "private", "community"]


class SnmpModule:
    name = "snmp"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in ("snmp", "snmptrap", "snmp-trap") or port.port == 161

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        for community in _COMMUNITIES[:2]:
            r = runner.run(f"snmp-walk-{community}",
                           ["snmpwalk", "-v", "2c", "-c", community,
                            "-t", "5", "-r", "1", target], timeout=120)
            save_output(ctx.scans_dir, f"snmpwalk_{community}.txt", r.output)
            if r.ok and r.stdout.strip() and "Timeout" not in r.stdout:
                out.append(note(self.name, port, "snmp-community",
                                f"community '{community}' works", "interesting"))
                break

        comm_file = os.path.join(ctx.scans_dir, "communities.txt")
        save_output(ctx.scans_dir, "communities.txt", "\n".join(_COMMUNITIES) + "\n")
        r = runner.run("snmp-onesixtyone",
                       ["onesixtyone", "-c", comm_file, "-w", "20", target],
                       timeout=60)
        save_output(ctx.scans_dir, "onesixtyone.txt", r.output)
        return out


MODULE = SnmpModule()
