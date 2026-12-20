"""NFS/RPC: showmount and rpcinfo listings."""
from __future__ import annotations

from core.models import Note, PortInfo
from modules.base import note, save_output


class RpcModule:
    name = "rpc"

    _SERVICES = {"rpcbind", "mountd", "nfs", "portmap", "nfs_acl", "nlockmgr"}

    def can_handle(self, port: PortInfo) -> bool:
        return port.service in self._SERVICES or port.port in (111, 2049)

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        out: list[Note] = []

        r = runner.run("nfs-showmount", ["showmount", "-e", target], timeout=30)
        save_output(ctx.scans_dir, "showmount.txt", r.output)
        exports = [
            l.strip() for l in r.stdout.splitlines()
            if l.strip() and not l.lower().startswith("export list")
        ]
        if exports:
            out.append(note(self.name, port, "nfs-exports",
                            "; ".join(exports[:5]), "notable"))

        r = runner.run("rpc-rpcinfo", ["rpcinfo", "-p", target], timeout=30)
        save_output(ctx.scans_dir, "rpcinfo.txt", r.output)
        if r.ok and r.stdout.count("\n") > 2:
            out.append(note(self.name, port, "rpc-services",
                            f"{len(r.stdout.splitlines())} RPC services registered"))
        return out


MODULE = RpcModule()
