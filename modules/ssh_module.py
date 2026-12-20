"""SSH: banner/version and supported auth methods."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import banner_grab, note, save_output


class SshModule:
    name = "ssh"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service == "ssh" or port.port == 22

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        out: list[Note] = []

        banner = banner_grab(target, port.port, timeout=5)
        save_output(ctx.scans_dir, "ssh_banner.txt", banner)
        if banner.startswith("SSH-"):
            out.append(note(self.name, port, "ssh-banner", banner.strip()[:160],
                            "notable"))

        r = ctx.runner.run("ssh-scripts",
                           ["nmap", "-p", str(port.port),
                            "--script", "ssh-hostkey,ssh-auth-methods",
                            "-Pn", "-n", target], timeout=300)
        save_output(ctx.scans_dir, "ssh_scripts.txt", r.output)
        if port.service_version():
            out.append(note(self.name, port, "ssh-version",
                            port.service_version(), "notable"))
        if "publickey" in r.stdout:
            out.append(note(self.name, port, "ssh-auth", "publickey offered"))
        return out


MODULE = SshModule()
