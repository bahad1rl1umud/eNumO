"""DNS: version disclosure, open recursion and zone-transfer attempt with dig."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import note, save_output


class DnsModule:
    name = "dns"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in ("domain", "dns") or port.port == 53

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        r = runner.run("dns-version-bind",
                       ["dig", "+short", "@" + target, "CH", "TXT", "version.bind"],
                       timeout=30)
        save_output(ctx.scans_dir, "dns_version.txt", r.output)
        if r.ok and r.stdout.strip():
            out.append(note(self.name, port, "dns-version",
                            r.stdout.strip().splitlines()[0][:120], "notable"))

        r = runner.run("dns-recursion",
                       ["dig", "+short", "@" + target, "example.com", "A"],
                       timeout=30)
        save_output(ctx.scans_dir, "dns_recursion.txt", r.output)
        if r.ok and r.stdout.strip():
            out.append(note(self.name, port, "dns-open-recursion",
                            "resolver answers for third-party zones",
                            "notable"))

        zone = ctx.hostname
        if zone:
            r = runner.run("dns-axfr", ["dig", "AXFR", zone, "@" + target],
                           timeout=60)
            save_output(ctx.scans_dir, "dns_axfr.txt", r.output)
            if "XFR size" in r.stdout or (
                "SOA" in r.stdout and r.stdout.count("SOA") > 1
            ):
                out.append(note(self.name, port, "zone-transfer",
                                f"AXFR accepted for {zone}", "interesting"))
        return out


MODULE = DnsModule()
