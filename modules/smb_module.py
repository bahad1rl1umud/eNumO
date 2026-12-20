"""SMB: enum4linux-ng, smbclient listing, smbmap null/guest session."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import note, save_output


class SmbModule:
    name = "smb"

    _SERVICES = {"netbios-ssn", "microsoft-ds", "smb", "smbdirect"}
    _PORTS = {139, 445}

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in self._SERVICES or port.port in self._PORTS

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        r = runner.run("smb-enum4linux", ["enum4linux-ng", "-A", target],
                       timeout=600)
        save_output(ctx.scans_dir, "enum4linux.txt", r.output)

        r = runner.run("smb-smbclient-list",
                       ["smbclient", "-N", "-L", f"//{target}", "-m", "SMB2"],
                       stdin_data="", timeout=60)
        save_output(ctx.scans_dir, "smbclient_list.txt", r.output)

        r = runner.run("smb-smbmap-null",
                       ["smbmap", "-H", target, "-u", "guest", "-p", ""],
                       timeout=120)
        save_output(ctx.scans_dir, "smbmap.txt", r.output)
        if "READ" in r.stdout.upper() or "WRITE" in r.stdout.upper():
            out.append(note(self.name, port, "null-smb-session",
                            "guest/null session granted share access",
                            "interesting"))

        r = runner.run("smb-nmap-scripts",
                       ["nmap", "-p", str(port.port), "--script",
                        "smb-security-mode,smb2-security-mode,smb2-capabilities",
                        "-Pn", "-n", target], timeout=300)
        save_output(ctx.scans_dir, "smb_nmap_scripts.txt", r.output)
        if "signing: enabled" not in r.stdout.lower() and "message_signing: disabled" in r.stdout.lower():
            out.append(note(self.name, port, "smb-signing-disabled",
                            "SMB signing is not required", "notable"))
        return out


MODULE = SmbModule()
