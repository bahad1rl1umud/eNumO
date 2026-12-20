"""SMTP/POP3/IMAP: banner grab + nmap user-enumeration scripts."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import banner_grab, note, save_output

_SCRIPTS = {
    "smtp": "smtp-commands,smtp-enum-users",
    "submission": "smtp-commands,smtp-enum-users",
    "pop3": "pop3-capabilities,pop3-ntlm-info",
    "imap": "imap-capabilities,imap-ntlm-info",
}


class MailModule:
    name = "mail"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in _SCRIPTS or port.port in (25, 110, 143, 465, 587, 993, 995)

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        out: list[Note] = []

        banner = banner_grab(target, port.port, timeout=5)
        save_output(ctx.scans_dir, f"mail_banner_{port.port}.txt", banner)
        if banner.strip() and not banner.startswith("<banner grab failed"):
            out.append(note(self.name, port, "mail-banner",
                            banner.strip().splitlines()[0][:160], "notable"))

        script = _SCRIPTS.get(port.service, "")
        if script:
            r = ctx.runner.run(f"mail-nmap-scripts-{port.port}",
                               ["nmap", "-p", str(port.port), "--script", script,
                                "-Pn", "-n", target], timeout=300)
            save_output(ctx.scans_dir, f"mail_scripts_{port.port}.txt", r.output)
            low = r.stdout.lower()
            if "users found" in low or "valid users" in low:
                out.append(note(self.name, port, "mail-user-enum",
                                "usernames enumerated via NSE", "interesting"))
        return out


MODULE = MailModule()
