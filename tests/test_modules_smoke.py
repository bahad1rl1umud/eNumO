"""Every module must survive a run where all external tools are missing."""
from __future__ import annotations

import tempfile

from core.dispatcher import ModuleContext, discover_modules, select_modules
from core.models import PortInfo
from core.runner import RunResult

PORTS = [
    PortInfo(21, "tcp", "open", "ftp"),
    PortInfo(22, "tcp", "open", "ssh", "OpenSSH", "8.9p1"),
    PortInfo(25, "tcp", "open", "smtp"),
    PortInfo(53, "tcp", "open", "domain"),
    PortInfo(80, "tcp", "open", "http", "nginx", "1.18.0"),
    PortInfo(111, "tcp", "open", "rpcbind"),
    PortInfo(139, "tcp", "open", "netbios-ssn"),
    PortInfo(161, "udp", "open", "snmp"),
    PortInfo(389, "tcp", "open", "ldap"),
    PortInfo(445, "tcp", "open", "microsoft-ds"),
    PortInfo(1433, "tcp", "open", "ms-sql-s"),
    PortInfo(3306, "tcp", "open", "mysql"),
    PortInfo(3389, "tcp", "open", "ms-wbt-server"),
    PortInfo(6379, "tcp", "open", "redis"),
]


class FakeRunner:
    """Pretends every external tool is missing (exit 127, no output)."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, module, args, timeout=None, stdin_data=None):
        self.calls.append(list(args))
        return RunResult(
            command=list(args),
            exit_code=127,
            stdout="",
            stderr=f"tool not found: {args[0]}",
            duration_s=0.0,
            timed_out=False,
        )


def test_modules_do_not_raise_when_tools_missing():
    modules = discover_modules()
    pairs = select_modules(modules, PORTS)
    assert pairs, "expected at least one module/port pair"
    with tempfile.TemporaryDirectory() as d:
        ctx = ModuleContext(runner=FakeRunner(), scans_dir=d, hostname="example.test")
        for module, port in pairs:
            notes = module.run("127.0.0.1", port, ctx)
            assert isinstance(notes, list)
            for n in notes:
                assert n.module and n.kind and n.service


def test_every_pair_is_reachable_by_some_module():
    modules = discover_modules()
    names = {m.name for m, _ in select_modules(modules, PORTS)}
    assert names == {m.name for m in modules}
