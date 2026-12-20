"""Databases (MySQL/PostgreSQL/Redis/MongoDB/MSSQL): banner + no-auth check."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import banner_grab, note, save_output

_SERVICES = {
    "mysql", "postgresql", "redis", "mongodb", "ms-sql-s", "ms-sql-m",
    "ms-sql-2000", "ms-sql-2005", "ms-sql-2008", "couchdb",
}

# Only NSE scripts that actually exist and are enumeration (not brute force).
_NMAP_SCRIPTS = {
    "mysql": "mysql-info,mysql-enum",
    "ms-sql-s": "ms-sql-info,ms-sql-config",
    "ms-sql-m": "ms-sql-info",
    "mongodb": "mongodb-info,mongodb-databases",
    "redis": "redis-info",
}


class DbModule:
    name = "db"

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in _SERVICES or port.port in (1433, 27017, 3306, 5432, 6379)

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        banner = banner_grab(target, port.port, timeout=5)
        save_output(ctx.scans_dir, f"db_banner_{port.port}.txt", banner)

        if port.service_version():
            out.append(note(self.name, port, "db-version",
                            port.service_version(), "notable"))

        if port.service == "redis":
            r = runner.run("redis-noauth", ["redis-cli", "-h", target, "ping"],
                           timeout=15)
            save_output(ctx.scans_dir, "redis_ping.txt", r.output)
            if "PONG" in r.stdout:
                out.append(note(self.name, port, "redis-no-auth",
                                "redis accepts unauthenticated PING",
                                "interesting"))
            r = runner.run("redis-info", ["redis-cli", "-h", target, "info", "server"],
                           timeout=15)
            save_output(ctx.scans_dir, "redis_info.txt", r.output)

        script = _NMAP_SCRIPTS.get(port.service, "")
        if script:
            r = runner.run(f"db-nmap-scripts-{port.port}",
                           ["nmap", "-p", str(port.port), "--script", script,
                            "-Pn", "-n", target], timeout=300)
            save_output(ctx.scans_dir, f"db_scripts_{port.port}.txt", r.output)
        return out


MODULE = DbModule()
