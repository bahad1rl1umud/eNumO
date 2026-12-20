"""FTP: anonymous login check and root listing."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import note, save_output


class FtpModule:
    name = "ftp"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in ("ftp", "ftp-data", "ftps") or port.port == 21

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        out: list[Note] = []
        r = ctx.runner.run(
            "ftp-anon-list",
            ["curl", "-sS", "--list-only", "-m", "20",
             f"ftp://anonymous:anonymous@{target}:{port.port}/"],
            timeout=30,
        )
        save_output(ctx.scans_dir, "ftp_anon.txt", r.output)
        if r.ok and r.stdout.strip():
            out.append(note(self.name, port, "anonymous-ftp",
                            "anonymous login accepted; files listed",
                            "interesting"))

        r = ctx.runner.run("ftp-nmap-scripts",
                           ["nmap", "-p", str(port.port),
                            "--script", "ftp-anon,ftp-bounce", "-Pn", "-n", target],
                           timeout=300)
        save_output(ctx.scans_dir, "ftp_nmap_scripts.txt", r.output)
        return out


MODULE = FtpModule()
