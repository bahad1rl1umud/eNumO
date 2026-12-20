"""LDAP/Kerberos/WinRM/RDP: anonymous bind and per-service nmap scripts."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import note, save_output

# Only NSE scripts that exist for each service.
_NMAP_SCRIPTS = {
    "ldap": "ldap-rootdse",
    "ldapssl": "ldap-rootdse",
    "kerberos-sec": "krb5-enum-users",
    "winrm": "http-title",
    "ms-wbt-server": "rdp-enum-encryption,rdp-ntlm-info",
}


class LdapModule:
    name = "ldap"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in _NMAP_SCRIPTS or port.port in (88, 389, 636, 3389, 5985, 5986)

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        if port.service in ("ldap", "ldapssl") or port.port in (389, 636):
            scheme = "ldaps" if (port.port == 636 or port.service == "ldapssl") else "ldap"
            r = runner.run("ldap-anon-bind",
                           ["ldapsearch", "-x", "-LLL", "-s", "base", "-b", "",
                            "-H", f"{scheme}://{target}:{port.port}",
                            "(objectClass=*)", "*"], timeout=60)
            save_output(ctx.scans_dir, f"ldap_anon_{port.port}.txt", r.output)
            if r.ok and "namingContexts" in r.stdout:
                out.append(note(self.name, port, "ldap-anonymous-bind",
                                "anonymous bind returned rootDSE", "interesting"))

        script = _NMAP_SCRIPTS.get(port.service, "")
        if not script and port.port == 3389:
            script = "rdp-enum-encryption,rdp-ntlm-info"
        elif not script and port.port in (5985, 5986):
            script = "http-title"  # WinRM HTTP endpoints expose a title/banner
        if script:
            r = runner.run(f"ldap-nmap-scripts-{port.port}",
                           ["nmap", "-p", str(port.port), "--script", script,
                            "-Pn", "-n", target], timeout=300)
            save_output(ctx.scans_dir, f"ldap_scripts_{port.port}.txt", r.output)
            if "domain:" in r.stdout.lower() or "netbios_computer_name" in r.stdout:
                out.append(note(self.name, port, "ad-info",
                                "host identity leaked via NSE", "notable"))
        return out


MODULE = LdapModule()
