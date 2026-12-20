"""Startup check for required external tools."""
from __future__ import annotations

import shutil

# Grouped only for readability; the check treats every entry the same.
REQUIRED_TOOLS = [
    # phase 1
    "nmap",
    # http
    "whatweb", "ffuf", "gobuster", "feroxbuster", "nikto", "curl",
    # smb / windows
    "enum4linux-ng", "smbclient", "smbmap",
    # phase 3
    "searchsploit",
    # dns / rpc / snmp
    "dig", "snmpwalk", "onesixtyone", "showmount", "rpcinfo",
    # directory / identity
    "ldapsearch",
    # databases
    "redis-cli",
]


def check_tools() -> dict[str, bool]:
    """Return {tool_name: is_installed} without failing on missing tools."""
    return {t: shutil.which(t) is not None for t in REQUIRED_TOOLS}


def missing_tools() -> list[str]:
    return [t for t, ok in check_tools().items() if not ok]
